// Package scheduler runs configured verify, prune-GC and sync jobs when their
// schedule is due. Schedules (hourly/daily/weekly/monthly) were stored and
// shown in the GUI but never executed; this turns them into real runs, reusing
// the same task registry + run logic as manual "Run now".
package scheduler

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/notify"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

const DefaultInterval = 60 * time.Second

// CleanupInterval is how often every datastore is pruned by its groups' own
// retention and garbage collected, with or without a configured prune-GC job
// and whatever the boxes are doing (EOS-2704).
const CleanupInterval = 6 * time.Hour

type Scheduler struct {
	dsMgr    *ds.Manager
	cfgMgr   *cfg.Manager
	active   bkp.ActiveSessions // in-flight sessions, so GC/prune skip live data (EBS-107)
	interval time.Duration

	mu      sync.Mutex
	running map[string]bool // overlap guard, keyed by store:kind:job

	// cleanupAttempt is when each store's cleanup last started. It backs the
	// six-hour interval up if the pass's report cannot be written to disk.
	cleanupAttempt map[string]time.Time

	// The three copy engines, swappable so tests can fail a single snapshot.
	pushToRemote   func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error)
	pullFromRemote func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error)
	pushToCloud    func(ctx context.Context, path string, t cloud.Target, progress func(int, int, string)) (*cloud.PushResult, error)
}

// New builds a scheduler. active supplies the in-flight upload sessions so the
// prune/GC jobs never delete a backup that is still uploading (EBS-107); it may
// be nil only in tests where no ingest is possible.
func New(dsMgr *ds.Manager, cfgMgr *cfg.Manager, active bkp.ActiveSessions) *Scheduler {
	return &Scheduler{
		dsMgr:    dsMgr,
		cfgMgr:   cfgMgr,
		active:   active,
		interval: DefaultInterval,
		running:  map[string]bool{},

		cleanupAttempt: map[string]time.Time{},

		pushToRemote: func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error) {
			return syncengine.RunPush(path, c, remoteDS, progress)
		},
		pullFromRemote: func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error) {
			return syncengine.RunSync(path, c, remoteDS, progress)
		},
		pushToCloud: cloud.PushDatastore,
	}
}

func (s *Scheduler) Start(ctx context.Context) {
	log.Printf("[scheduler] started (tick %s)", s.interval)
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tick(time.Now())
		}
	}
}

// tick scans every datastore's jobs and launches the ones that are due and not
// already running.
func (s *Scheduler) tick(now time.Time) {
	for _, store := range s.dsMgr.List() {
		s.maybeCleanup(store, now)
		jm, err := ds.NewJobManager(store.Name)
		if err != nil {
			log.Printf("[scheduler] %s: load jobs failed: %v", store.Name, err)
			continue
		}
		store := store

		for _, j := range jm.VerifyJobs.List() {
			job := j
			if !due(job.NextRun, now) {
				continue
			}
			s.launch(store.Name+":verify:"+job.Name, job.Schedule,
				func() { s.runVerify(store) },
				func(next string) error { job.NextRun = next; _, e := jm.VerifyJobs.Update(job.Name, job); return e })
		}
		for _, j := range jm.PruneGC.List() {
			job := j
			if !due(job.NextRun, now) {
				continue
			}
			s.launch(store.Name+":prunegc:"+job.Name, job.Schedule,
				func() { s.runPruneGC(store, job) },
				func(next string) error { job.NextRun = next; _, e := jm.PruneGC.Update(job.Name, job); return e })
		}
		for _, j := range jm.SyncJobs.List() {
			job := j
			if !due(job.NextRun, now) {
				continue
			}
			s.launch(store.Name+":sync:"+job.Name, job.Schedule,
				func() { s.runSync(store, job) },
				func(next string) error { job.NextRun = next; _, e := jm.SyncJobs.Update(job.Name, job); return e })
		}
	}
}

// maybeCleanup starts a retention-and-collection pass when the datastore's last
// one is older than CleanupInterval. The last pass is read from the datastore's
// own record, so a restart neither skips a due pass nor repeats a recent one.
func (s *Scheduler) maybeCleanup(store ds.Config, now time.Time) {
	if !s.cleanupDueFor(store, now) {
		return
	}
	s.launch(store.Name+":cleanup", "", func() { s.runCleanup(store) }, func(string) error { return nil })
}

// cleanupDueFor takes the later of the datastore's recorded last pass and this
// process's last attempt, so a lost report cannot cause a pass every tick.
func (s *Scheduler) cleanupDueFor(store ds.Config, now time.Time) bool {
	var last *time.Time
	if st, _ := bkp.LoadState(store.Path); st != nil {
		switch {
		case st.LastBuiltinCleanup != nil:
			last = st.LastBuiltinCleanup
		case st.LastCleanup != nil && st.LastCleanup.Job == "":
			// Recorded before the built-in pass had its own clock.
			last = &st.LastCleanup.FinishedAt
		}
	}
	s.mu.Lock()
	if at, ok := s.cleanupAttempt[store.Name]; ok && (last == nil || at.After(*last)) {
		last = &at
	}
	s.mu.Unlock()
	return cleanupDue(last, now)
}

func cleanupDue(last *time.Time, now time.Time) bool {
	return last == nil || now.Sub(*last) >= CleanupInterval
}

func (s *Scheduler) runCleanup(store ds.Config) {
	defer bkp.LockStore(store.Path)()
	s.mu.Lock()
	s.cleanupAttempt[store.Name] = time.Now()
	s.mu.Unlock()
	t := tasks.Default.Start(store.Name, "cleanup", time.Now())
	rep, err := bkp.RunCleanup(store.Path, s.active)
	tasks.Default.Finish(t, err, time.Now())
	if rep == nil {
		log.Printf("[scheduler] %s: cleanup failed: %v", store.Name, err)
		return
	}
	freed := "no garbage collection result"
	if rep.GC != nil {
		freed = fmt.Sprintf("%d chunks removed, %s freed", rep.GC.ChunksRemoved, rep.GC.BytesFreedHuman)
	}
	log.Printf("[scheduler] %s: cleanup removed %d snapshot(s) in %d group(s); %s; %d error(s)",
		store.Name, rep.SnapshotsRemoved, rep.GroupsPruned, freed, len(rep.Errors))
	if len(rep.Errors) > 0 {
		s.alert("Backup server cleanup had errors: "+store.Name, strings.Join(rep.Errors, "\n"))
	}
}

// launch claims the overlap guard, runs fn in a goroutine, then advances and
// persists next_run when the run finishes.
func (s *Scheduler) launch(key, schedule string, fn func(), setNext func(next string) error) {
	s.mu.Lock()
	if s.running[key] {
		s.mu.Unlock()
		return
	}
	s.running[key] = true
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.running, key)
			s.mu.Unlock()
		}()
		log.Printf("[scheduler] running %s", key)
		fn()
		if err := setNext(advance(schedule, time.Now())); err != nil {
			log.Printf("[scheduler] %s: persist next_run failed: %v", key, err)
		}
	}()
}

// due reports whether a job is due: never-run (empty next_run), an unparseable
// value, or a next_run that is now or in the past.
func due(nextRun string, now time.Time) bool {
	if nextRun == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, nextRun)
	if err != nil {
		return true
	}
	return !now.Before(t)
}

// advance returns the next run time (RFC3339) after running at now.
func advance(schedule string, now time.Time) string {
	return now.Add(scheduleInterval(schedule)).UTC().Format(time.RFC3339)
}

// scheduleInterval maps a cadence name to a fixed interval. This is NOT a cron
// parser and never has been.
//
// The API now rejects anything outside ds.Schedules (EBS-150), but jobs written
// before that check — including ones configured with a cron expression — are
// still on disk. They keep running daily rather than not at all, but the
// fallback is no longer silent: an operator who set "0 2 * * *" and wondered why
// it ran at some unrelated hour previously had nothing to go on.
func scheduleInterval(schedule string) time.Duration {
	switch schedule {
	case "hourly":
		return time.Hour
	case "weekly":
		return 7 * 24 * time.Hour
	case "monthly":
		return 30 * 24 * time.Hour
	case "daily", "":
		return 24 * time.Hour
	default:
		warnUnknownSchedule(schedule)
		return 24 * time.Hour
	}
}

// warnUnknownSchedule logs each unrecognised cadence once, so a job that fires
// every tick cannot flood the journal.
var (
	warnedSchedulesMu sync.Mutex
	warnedSchedules   = map[string]bool{}
)

func warnUnknownSchedule(schedule string) {
	warnedSchedulesMu.Lock()
	defer warnedSchedulesMu.Unlock()
	if warnedSchedules[schedule] {
		return
	}
	warnedSchedules[schedule] = true
	log.Printf("[scheduler] unrecognised schedule %q — running it daily. EBS does not parse cron; use one of %s",
		schedule, strings.Join(ds.Schedules, ", "))
}

// --- runners (mirror the manual "Run now" paths) ---

func (s *Scheduler) runVerify(store ds.Config) {
	t := tasks.Default.Start(store.Name, "verify", time.Now())
	res, err := bkp.RunVerifyWithSessions(store.Path, s.repairSourceFor(store.Name), s.active, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		log.Printf("[scheduler] %s: verify failed: %v", store.Name, err)
		return
	}
	if res.ChunksRepaired > 0 {
		log.Printf("[scheduler] %s: verify self-healed %d chunk(s)", store.Name, res.ChunksRepaired)
	}
	if res.ChunksUnrepairable > 0 {
		s.alert(fmt.Sprintf("Verify found unrepairable chunks: %s", store.Name),
			fmt.Sprintf("Datastore %q has %d chunk(s) that are missing/corrupt and could not be repaired from a remote. %d were self-healed.",
				store.Name, res.ChunksUnrepairable, res.ChunksRepaired))
	}
}

// repairSourceFor builds a self-healing repair source from the datastore's first
// sync job remote, or nil if none is configured.
func (s *Scheduler) repairSourceFor(name string) bkp.RepairSource {
	jm, err := ds.NewJobManager(name)
	if err != nil {
		return nil
	}
	for _, sj := range jm.SyncJobs.List() {
		rem := s.cfgMgr.Remotes.Get(sj.Remote)
		if rem != nil && rem.Token != "" {
			client := syncengine.NewClient(rem.Host, rem.Port, rem.Token, rem.Fingerprint, 0, rem.AllowPrivate)
			return client.RepairSource(sj.RemoteDatastore)
		}
	}
	return nil
}

// alert sends a notification to every enabled target (best-effort).
func (s *Scheduler) alert(subject, body string) {
	if s.cfgMgr == nil {
		return
	}
	for _, n := range s.cfgMgr.Notifications.List() {
		if !n.Enabled {
			continue
		}
		if err := notify.Send(n.Type, n.Endpoint, n.AllowPrivate, subject, body); err != nil {
			log.Printf("[scheduler] alert to %q failed: %v", n.Name, err)
		}
	}
}

func (s *Scheduler) runPruneGC(store ds.Config, job ds.PruneGCJob) {
	defer bkp.LockStore(store.Path)()
	policy := bkp.RetentionPolicy{
		KeepLast: job.KeepLast, KeepHourly: job.KeepHourly, KeepDaily: job.KeepDaily,
		KeepWeekly: job.KeepWeekly, KeepMonthly: job.KeepMonthly, KeepYearly: job.KeepYearly,
	}
	var groups []string
	if content, err := ds.ListContent(store.Path); err == nil {
		for _, g := range content {
			groups = append(groups, g.BackupType+"/"+g.BackupID)
		}
	} else {
		log.Printf("[scheduler] %s: list backups failed, nothing pruned: %v", store.Name, err)
	}
	t := tasks.Default.Start(store.Name, "gc", time.Now())
	rep, err := bkp.RunCleanupWithPolicy(store.Path, job.Name, groups, policy, s.active, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		log.Printf("[scheduler] %s: gc failed: %v", store.Name, err)
	}
	if rep != nil {
		for _, e := range rep.Errors {
			log.Printf("[scheduler] %s: %s", store.Name, e)
		}
	}
}

func (s *Scheduler) runSync(store ds.Config, job ds.SyncJob) {
	defer bkp.LockStore(store.Path)()
	if job.Direction == "cloud" {
		tgt := s.cfgMgr.S3Targets.Get(job.Target)
		if tgt == nil || tgt.SecretKey == "" {
			log.Printf("[scheduler] %s/%s: cloud target %q missing or unconfigured", store.Name, job.Name, job.Target)
			s.alert("Cloud push skipped: "+store.Name, "Cloud target '"+job.Target+"' is missing or has no secret key.")
			return
		}
		ct := cloud.Target{
			Endpoint: tgt.Endpoint, Bucket: tgt.Bucket, Region: tgt.Region,
			AccessKeyID: tgt.AccessKeyID, SecretKey: tgt.SecretKey, Prefix: tgt.Prefix,
			UseSSL: tgt.UseSSL, ObjectLockDays: tgt.ObjectLockDays, AllowPrivate: tgt.AllowPrivate,
		}
		t := tasks.Default.Start(store.Name, "cloud-push", time.Now())
		res, err := s.pushToCloud(context.Background(), store.Path, ct, func(cur, total int, stage string) {
			tasks.Default.Progress(t, cur, total, stage, time.Now())
		})
		if err == nil && res != nil {
			err = syncengine.FailedSnapshots(res.Errors)
		}
		tasks.Default.Finish(t, err, time.Now())
		if err != nil {
			log.Printf("[scheduler] %s/%s: cloud push failed: %v", store.Name, job.Name, err)
			s.alert("Cloud push failed: "+store.Name, err.Error())
		}
		return
	}
	remote := s.cfgMgr.Remotes.Get(job.Remote)
	if remote == nil {
		log.Printf("[scheduler] %s/%s: remote %q not configured", store.Name, job.Name, job.Remote)
		return
	}
	if remote.Token == "" {
		log.Printf("[scheduler] %s/%s: remote %q has no API token", store.Name, job.Name, remote.Name)
		return
	}
	client := syncengine.NewClient(remote.Host, remote.Port, remote.Token, remote.Fingerprint, syncengine.ParseRate(job.BandwidthLimit), remote.AllowPrivate)
	t := tasks.Default.Start(store.Name, "sync", time.Now())
	progress := func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	}
	var (
		res *syncengine.SyncResult
		err error
	)
	if job.Direction == "push" {
		res, err = s.pushToRemote(store.Path, client, job.RemoteDatastore, progress)
	} else {
		res, err = s.pullFromRemote(store.Path, client, job.RemoteDatastore, progress)
	}
	engineRan := err == nil
	if engineRan && res != nil {
		err = syncengine.FailedSnapshots(res.Errors)
	}
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		log.Printf("[scheduler] %s/%s: sync failed: %v", store.Name, job.Name, err)
		s.alert("Sync failed: "+store.Name, err.Error())
	}
	if !engineRan {
		return
	}
	if remote.Fingerprint == "" && client.Fingerprint != "" {
		updated := *remote
		updated.Fingerprint = client.Fingerprint
		if _, uerr := s.cfgMgr.Remotes.Update(remote.Name, updated); uerr != nil {
			log.Printf("[scheduler] %s: record fingerprint failed: %v", remote.Name, uerr)
		}
	}
}
