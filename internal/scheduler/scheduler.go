// Package scheduler runs configured verify, prune-GC and sync jobs when their
// schedule is due. Schedules (hourly/daily/weekly/monthly) were stored and
// shown in the GUI but never executed; this turns them into real runs, reusing
// the same task registry + run logic as manual "Run now".
package scheduler

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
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

type Scheduler struct {
	dsMgr    *ds.Manager
	cfgMgr   *cfg.Manager
	active   bkp.ActiveSessions // in-flight sessions, so GC/prune skip live data (EBS-107)
	interval time.Duration

	mu      sync.Mutex
	running map[string]bool // overlap guard, keyed by store:kind:job

	// cleanupLast is when each datastore's built-in cleanup last started or was
	// skipped, kept in memory so a tick never has to read the datastore's state
	// file. Keyed by name and path together: a datastore removed and added
	// again under the same name may live somewhere else.
	cleanupLast map[string]*time.Time

	// cleanupAway marks a removable datastore that was not there when last
	// looked for.
	cleanupAway map[string]bool

	// present reports whether a removable datastore's disk is connected.
	present func(path string) bool

	// cleanupDisk is the chunk-store folder each removable datastore had when
	// last looked at, and diskAt reads it: a different folder at the same
	// path is a different disk.
	cleanupDisk map[string]os.FileInfo
	diskAt      func(path string) os.FileInfo

	// Built-in recovery check tracking, mirroring cleanupLast / cleanupAway /
	// cleanupDisk so an idle datastore is never opened when nothing is due.
	recoveryLast    map[string]*time.Time
	recoveryRetryAt map[string]time.Time // after a run that found nothing to check
	recoveryUnsaved map[string]int       // runs in a row whose results could not be saved
	recoveryOne     chan struct{}        // one test restore at a time, server-wide
	recoveryAway    map[string]bool
	recoveryDisk    map[string]os.FileInfo
	recoveryAlerted map[string]bool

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

		cleanupLast:     map[string]*time.Time{},
		cleanupAway:     map[string]bool{},
		cleanupDisk:     map[string]os.FileInfo{},
		recoveryLast:    map[string]*time.Time{},
		recoveryRetryAt: map[string]time.Time{},
		recoveryUnsaved: map[string]int{},
		recoveryOne:     make(chan struct{}, 1),
		recoveryAway:    map[string]bool{},
		recoveryDisk:    map[string]os.FileInfo{},
		recoveryAlerted: map[string]bool{},
		diskAt: func(path string) os.FileInfo {
			fi, _ := os.Stat(filepath.Join(path, ".chunks"))
			return fi
		},
		present: func(path string) bool { return bkp.NewChunkStore(path).IsInitialized() },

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
		s.maybeRecoveryCheck(store, now)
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
				func() bool { return s.runVerify(store, job) },
				func(next string, persist bool) error {
					return jm.VerifyJobs.Mutate(job.Name, func(j *ds.VerifyJob) { j.NextRun = next }, persist)
				})
		}
		for _, j := range jm.PruneGC.List() {
			job := j
			if !due(job.NextRun, now) {
				continue
			}
			s.launch(store.Name+":prunegc:"+job.Name, job.Schedule,
				func() bool { s.runPruneGC(store, job); return true },
				func(next string, persist bool) error {
					return jm.PruneGC.Mutate(job.Name, func(j *ds.PruneGCJob) { j.NextRun = next }, persist)
				})
		}
		for _, j := range jm.SyncJobs.List() {
			job := j
			if !due(job.NextRun, now) {
				continue
			}
			s.launch(store.Name+":sync:"+job.Name, job.Schedule,
				func() bool { s.runSync(store, job); return true },
				func(next string, persist bool) error {
					return jm.SyncJobs.Mutate(job.Name, func(j *ds.SyncJob) { j.NextRun = next }, persist)
				})
		}
	}
}

// maybeCleanup starts a retention-and-collection pass when one is due by the
// datastore's cleanup schedule. When nothing has changed since the last pass
// left the datastore clean, the pass is skipped without opening a file on it,
// so an idle array's drives stay asleep (EBS-189).
func (s *Scheduler) maybeCleanup(store ds.Config, now time.Time) {
	if !s.cleanupDueFor(store, now) {
		return
	}
	if since, clean := bkp.CleanSince(store.Path); clean {
		s.skipCleanup(store, now, since)
		return
	}
	s.launch(store.Name+":cleanup", "", func() bool { s.runCleanup(store); return true }, func(string, bool) error { return nil })
}

// skipCleanup counts a skipped pass as this cycle's pass, so it is not due again
// on the next tick, and reports it from memory only.
func (s *Scheduler) skipCleanup(store ds.Config, now, since time.Time) {
	s.mu.Lock()
	s.cleanupLast[cleanupKey(store)] = &now
	s.mu.Unlock()
	bkp.NoteSkipped(store.Path)
	t := tasks.Default.Start(store.Name, "cleanup", now)
	tasks.Default.Finish(t, nil, now)
	tasks.Default.Progress(t, 0, 0, "Cleanup skipped: nothing changed since "+since.UTC().Format("2006-01-02 15:04 UTC"), now)
	log.Printf("[scheduler] %s: cleanup skipped, nothing changed since %s", store.Name, since.UTC().Format(time.RFC3339))
}

func cleanupKey(store ds.Config) string { return store.Name + "\x00" + store.Path }

// cleanupDueFor reports whether the datastore's cleanup schedule has come
// round. The last pass is read from the datastore's own record once, the first
// time this name and path is seen, so a restart neither skips a due pass nor
// repeats a recent one; after that it is kept in memory, and set when a pass
// starts so a lost report cannot cause a pass every tick. A removable disk that
// is not connected is neither read nor remembered, and is read afresh when it
// comes back.
func (s *Scheduler) cleanupDueFor(store ds.Config, now time.Time) bool {
	key := cleanupKey(store)
	if store.Removable {
		// Judged by the datastore itself, not by its path being a mount point:
		// a removable datastore may be a folder on the disk.
		if !s.present(store.Path) {
			s.mu.Lock()
			s.cleanupAway[key] = true
			s.mu.Unlock()
			return false
		}
		// A disk swapped for another between two looks was never seen away:
		// the folder at the path is then a different folder.
		disk := s.diskAt(store.Path)
		if disk == nil {
			// It is there but could not be looked at. What was last seen is
			// kept, and cleanup waits until it can be told which disk this is.
			return false
		}
		s.mu.Lock()
		was := s.cleanupDisk[key]
		swapped := was != nil && !os.SameFile(was, disk)
		s.cleanupDisk[key] = disk
		if s.cleanupAway[key] || swapped {
			// Back after being away, or another disk: its own record says when
			// it was last cleaned, not what this server remembers, and
			// whatever was true of the datastore before may not be true now.
			delete(s.cleanupAway, key)
			delete(s.cleanupLast, key)
			bkp.MarkChanged(store.Path)
			// And nothing verified on it before it left is taken on trust:
			// its next verify reads everything, whatever the job says. The
			// mount watcher does the same for a datastore that is itself a
			// mount point; this covers one in a folder of its disk.
			bkp.RequireFullVerify(store.Path)
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	last, seen := s.cleanupLast[key]
	s.mu.Unlock()
	if !seen {
		last = lastBuiltinCleanup(store.Path)
		s.mu.Lock()
		s.cleanupLast[key] = last
		s.mu.Unlock()
	}
	return cleanupDue(last, now, scheduleInterval(store.EffectiveCleanupSchedule()))
}

func lastBuiltinCleanup(path string) *time.Time {
	st, _ := bkp.LoadState(path)
	if st == nil {
		return nil
	}
	switch {
	case st.LastBuiltinCleanup != nil:
		return st.LastBuiltinCleanup
	case st.LastCleanup != nil && st.LastCleanup.Job == "":
		// Recorded before the built-in pass had its own clock.
		return &st.LastCleanup.FinishedAt
	}
	return nil
}

func cleanupDue(last *time.Time, now time.Time, interval time.Duration) bool {
	return last == nil || now.Sub(*last) >= interval
}

func (s *Scheduler) runCleanup(store ds.Config) {
	defer bkp.LockStore(store.Path)()
	started := time.Now()
	s.mu.Lock()
	s.cleanupLast[cleanupKey(store)] = &started
	s.mu.Unlock()
	t := tasks.Default.Start(store.Name, "cleanup", time.Now())
	rep, err := bkp.RunCleanup(store.Path, s.active)
	if rep != nil && len(rep.Paused) > 0 {
		tasks.Default.Paused(t, pausedStage(rep), time.Now())
	} else {
		tasks.Default.Finish(t, err, time.Now())
	}
	if rep == nil {
		log.Printf("[scheduler] %s: cleanup failed: %v", store.Name, err)
		return
	}
	if len(rep.Paused) > 0 {
		s.alertPaused(store, rep)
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

// launch claims the overlap guard, runs fn in a goroutine, then advances
// next_run when the run finishes. fn reports whether the run did anything: the
// next run time of one that did nothing is kept in memory and not written, so
// a skipped verify does not wake the disk the job files are on.
// launch starts fn unless a run with the same key is going, and reports
// whether it started one.
func (s *Scheduler) launch(key, schedule string, fn func() bool, setNext func(next string, persist bool) error) bool {
	s.mu.Lock()
	if s.running[key] {
		s.mu.Unlock()
		return false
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
		worked := fn()
		if err := setNext(advance(schedule, time.Now()), worked); err != nil {
			log.Printf("[scheduler] %s: persist next_run failed: %v", key, err)
		}
	}()
	return true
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

// warnBadReverifyAge logs a saved re-verify age that cannot be read, once per
// job and value, so a job that runs every day does not flood the journal.
var (
	warnedAgesMu sync.Mutex
	warnedAges   = map[string]bool{}
)

func warnBadReverifyAge(store, job, value, using string) {
	k := store + "\x00" + job + "\x00" + value
	warnedAgesMu.Lock()
	defer warnedAgesMu.Unlock()
	if warnedAges[k] {
		return
	}
	warnedAges[k] = true
	log.Printf("[scheduler] %s: verify job %q has a re-verify age %q that is not a number of days like 30d; using %s", store, job, value, using)
}

// --- runners (mirror the manual "Run now" paths) ---

// runVerify runs one verify job with that job's own re-verify age: backups that
// passed an earlier verify are left unread until they are that old (EBS-188).
// runVerify reports whether the run read the datastore: false only for a run
// skipped whole because nothing had changed and nothing was due.
func (s *Scheduler) runVerify(store ds.Config, job ds.VerifyJob) bool {
	age, label, understood := job.ReverifyAge()
	if !understood {
		warnBadReverifyAge(store.Name, job.Name, job.OutdatedAfter, label)
	}
	t := tasks.Default.Start(store.Name, "verify", time.Now())
	res, err := bkp.RunVerifyWithSessions(store.Path, s.repairSourceFor(store.Name), s.active, bkp.VerifyOptions{ReverifyAfter: age, Datastore: store.Name}, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		log.Printf("[scheduler] %s: verify failed: %v", store.Name, err)
		return true
	}
	tasks.Default.Progress(t, 0, 0, fmt.Sprintf("%d checked, %d already verified", res.SnapshotsChecked, res.SnapshotsAlreadyVerified), time.Now())
	if res.ChunksRepaired > 0 {
		log.Printf("[scheduler] %s: verify self-healed %d chunk(s)", store.Name, res.ChunksRepaired)
	}
	if res.ChunksUnrepairable > 0 {
		s.alert(fmt.Sprintf("Verify found unrepairable chunks: %s", store.Name),
			fmt.Sprintf("Datastore %q has %d chunk(s) that are missing/corrupt and could not be repaired from a remote. %d were self-healed.",
				store.Name, res.ChunksUnrepairable, res.ChunksRepaired))
	}
	return !res.SkippedWhole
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
// alert sends to every enabled notification target. It reports false only
// when there were targets and none could be reached, so the caller can try
// again later.
func (s *Scheduler) alert(subject, body string) bool {
	if s.cfgMgr == nil {
		return true
	}
	sent, failed := 0, 0
	for _, n := range s.cfgMgr.Notifications.List() {
		if !n.Enabled {
			continue
		}
		if err := notify.Send(n.Type, n.Endpoint, n.AllowPrivate, subject, body); err != nil {
			log.Printf("[scheduler] alert to %q failed: %v", n.Name, err)
			failed++
			continue
		}
		sent++
	}
	return sent > 0 || failed == 0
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
	if rep != nil && len(rep.Paused) > 0 {
		tasks.Default.Paused(t, pausedStage(rep), time.Now())
	} else {
		tasks.Default.Finish(t, err, time.Now())
	}
	if err != nil {
		log.Printf("[scheduler] %s: gc failed: %v", store.Name, err)
	}
	if rep != nil {
		s.alertPaused(store, rep)
		for _, e := range rep.Errors {
			log.Printf("[scheduler] %s: %s", store.Name, e)
		}
	}
}

// pausedStage is what a paused pass's task says it did.
func pausedStage(rep *bkp.CleanupReport) string {
	if rep.SnapshotsRemoved > 0 {
		return fmt.Sprintf("retention removed %d expired backup(s), no chunk deleted: %s", rep.SnapshotsRemoved, rep.Paused[0])
	}
	return "nothing deleted: " + rep.Paused[0]
}

// alertPaused tells the owner, once per pause, that cleanup deleted nothing
// because backups have gone that the server did not remove (EBS-220).
func (s *Scheduler) alertPaused(store ds.Config, rep *bkp.CleanupReport) {
	if len(rep.Paused) == 0 {
		return
	}
	if rep.SnapshotsRemoved > 0 {
		log.Printf("[scheduler] %s: cleanup paused after retention removed %d expired backup(s); no chunk deleted: %s", store.Name, rep.SnapshotsRemoved, rep.Paused[0])
	} else {
		log.Printf("[scheduler] %s: cleanup paused, nothing deleted: %s", store.Name, rep.Paused[0])
	}
	pause, ok := bkp.PauseToAlert(store.Path)
	if !ok {
		return
	}
	deleted := "Nothing was deleted."
	if pause.SnapshotsRemoved > 0 {
		// Retention ran before the collection found the problem; the count is
		// kept with the pause, so an alert sent on a later try still says so.
		deleted = fmt.Sprintf("Before cleanup paused, retention removed %d expired backup(s). No backup data (chunks) was deleted.", pause.SnapshotsRemoved)
	}
	body := strings.Join(pause.Reasons, "\n") + "\n\n" + deleted + " If a disk is absent, bring it back and the next cleanup carries on by itself. " +
		"If these backups are really gone, open the datastore's Summary tab and choose \"They are gone, carry on\"."
	if s.alert("Backup server paused cleanup: "+store.Name, body) {
		bkp.PauseAlerted(store.Path, pause.Key)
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
