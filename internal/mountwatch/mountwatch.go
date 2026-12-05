// Package mountwatch watches removable (rotation) datastores for mount and
// unmount events. When a removable disk reappears it runs that datastore's
// configured verify/prune/GC jobs (a schedule alone would skip them if the disk wasn't
// mounted at schedule time), and when a disk hasn't been seen in a while it
// alerts the configured notification targets.
package mountwatch

import (
	"context"
	"fmt"
	"log"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/notify"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

const (
	DefaultInterval       = 30 * time.Second
	DefaultStaleThreshold = 7 * 24 * time.Hour
)

type Watcher struct {
	interval       time.Duration
	staleThreshold time.Duration

	active bkp.ActiveSessions // in-flight sessions, so on-mount GC/prune skip live data (EBS-107)

	mounted map[string]bool // datastore name -> last observed mount state
	alerted map[string]bool // datastore name -> stale alert already sent (dedup)

	// Injectable seams for tests.
	listStores        func() []ds.Config
	markSeen          func(name string, t time.Time) error
	listNotifications func() []cfg.Notification
	isMounted         func(path string) bool
	runJobs           func(store ds.Config)
	notify            func(typ, endpoint string, allowPrivate bool, subject, body string) error
}

// New builds a mount watcher. active supplies the in-flight upload sessions so
// the on-mount prune/GC never delete a backup still uploading (EBS-107); it may
// be nil only in tests.
func New(dsMgr *ds.Manager, cfgMgr *cfg.Manager, active bkp.ActiveSessions) *Watcher {
	w := &Watcher{
		interval:       DefaultInterval,
		staleThreshold: DefaultStaleThreshold,
		active:         active,
		mounted:        map[string]bool{},
		alerted:        map[string]bool{},
		isMounted:      ds.IsMountpoint,
		notify:         notify.Send,
	}
	w.listStores = dsMgr.List
	w.markSeen = dsMgr.MarkSeen
	w.listNotifications = cfgMgr.Notifications.List
	w.runJobs = w.defaultRunJobs
	return w
}

func (w *Watcher) Start(ctx context.Context) {
	log.Printf("[mountwatch] started (interval %s, stale threshold %s)", w.interval, w.staleThreshold)
	t := time.NewTicker(w.interval)
	defer t.Stop()
	// Prime mount state at boot so an already-mounted disk isn't treated as a
	// fresh rotation event on the first tick.
	w.scan(time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.scan(time.Now())
		}
	}
}

func (w *Watcher) scan(now time.Time) {
	for _, store := range w.listStores() {
		if !store.Removable {
			continue
		}
		cur := w.isMounted(store.Path)
		prev, known := w.mounted[store.Name]
		w.mounted[store.Name] = cur

		if cur {
			// Present: record it, clear any stale alert, and run jobs only on a
			// genuine unmounted -> mounted transition (not on the boot prime).
			if err := w.markSeen(store.Name, now); err != nil {
				log.Printf("[mountwatch] %s: mark seen failed: %v", store.Name, err)
			}
			delete(w.alerted, store.Name)
			if mountedNow(known, prev, cur) {
				// The disk may have been written elsewhere while away, so what
				// the last cleanup saw is no longer known to hold (EBS-189).
				bkp.MarkChanged(store.Path)
				// Whichever verify runs first, this watcher's or a scheduled
				// one, reads everything: nothing verified before the disk left
				// is taken on trust, and the request stands until a full read
				// has completed.
				bkp.RequireFullVerify(store.Path)
				log.Printf("[mountwatch] %s mounted at %s — running pending jobs", store.Name, store.Path)
				w.runJobs(store)
			}
			continue
		}

		if known && prev {
			// Just unplugged: it may be damaged or swapped before it returns,
			// so nothing said about it is kept.
			bkp.DropVerified(store.Path)
		}

		// Absent: alert once when it has been gone longer than the threshold.
		var lastSeen time.Time
		if store.LastSeen != nil {
			lastSeen = *store.LastSeen
		}
		alert, nowAlerted := staleDecision(lastSeen, now, w.staleThreshold, w.alerted[store.Name])
		if alert {
			w.fireStale(store, now.Sub(lastSeen))
		}
		if nowAlerted {
			w.alerted[store.Name] = true
		}
	}
}

// mountedNow reports a fresh unmounted -> mounted transition. The first
// observation (known == false) only records state, so a disk already present
// at boot does not trigger a job run.
func mountedNow(known, prev, cur bool) bool {
	return known && !prev && cur
}

// staleDecision mirrors the watchdog's: a removable disk is stale once it has
// not been seen in longer than threshold; alert once, then dedup.
func staleDecision(lastSeen, now time.Time, threshold time.Duration, alreadyAlerted bool) (alert, nowAlerted bool) {
	stale := !lastSeen.IsZero() && now.Sub(lastSeen) > threshold
	if !stale {
		return false, false
	}
	return !alreadyAlerted, true
}

func (w *Watcher) fireStale(store ds.Config, age time.Duration) {
	subject := fmt.Sprintf("Rotation disk stale: %s", store.Name)
	body := fmt.Sprintf("Removable datastore %q (%s) has not been seen mounted in %s. "+
		"Connect the disk so its pending verify/prune/GC jobs can run.",
		store.Name, store.Path, humanizeDur(age))
	var sent int
	for _, n := range w.listNotifications() {
		if !n.Enabled {
			continue
		}
		if err := w.notify(n.Type, n.Endpoint, n.AllowPrivate, subject, body); err != nil {
			log.Printf("[mountwatch] alert to %q failed: %v", n.Name, err)
			continue
		}
		sent++
	}
	log.Printf("[mountwatch] %s — alerted %d target(s)", subject, sent)
}

// defaultRunJobs runs the datastore's configured verify/prune/GC jobs. Sync
// jobs are not auto-run because EBS has no sync execution engine yet.
func (w *Watcher) defaultRunJobs(store ds.Config) {
	jm, err := ds.NewJobManager(store.Name)
	if err != nil {
		log.Printf("[mountwatch] %s: load jobs failed: %v", store.Name, err)
		return
	}

	if len(jm.VerifyJobs.List()) > 0 {
		t := tasks.Default.Start(store.Name, "verify", time.Now())
		// A disk that has been away may have been damaged or swapped, so it is
		// read in full when it comes back.
		_, err := bkp.RunVerifyWithSessions(store.Path, nil, w.active, bkp.VerifyOptions{Full: true}, func(cur, total int, stage string) {
			tasks.Default.Progress(t, cur, total, stage, time.Now())
		})
		tasks.Default.Finish(t, err, time.Now())
		if err != nil {
			log.Printf("[mountwatch] %s: verify failed: %v", store.Name, err)
		}
	}

	if pruneJobs := jm.PruneGC.List(); len(pruneJobs) > 0 {
		job := pruneJobs[0]
		policy := bkp.RetentionPolicy{
			KeepLast:    job.KeepLast,
			KeepHourly:  job.KeepHourly,
			KeepDaily:   job.KeepDaily,
			KeepWeekly:  job.KeepWeekly,
			KeepMonthly: job.KeepMonthly,
			KeepYearly:  job.KeepYearly,
		}
		if groups, err := ds.ListContent(store.Path); err == nil {
			for _, g := range groups {
				if _, err := bkp.RunPruneSafe(store.Path, g.BackupType, g.BackupID, policy, false, w.active); err != nil {
					log.Printf("[mountwatch] %s: prune %s/%s failed: %v", store.Name, g.BackupType, g.BackupID, err)
				}
			}
		}
		t := tasks.Default.Start(store.Name, "gc", time.Now())
		_, err := bkp.RunGCSafe(store.Path, w.active, func(cur, total int, stage string) {
			tasks.Default.Progress(t, cur, total, stage, time.Now())
		})
		tasks.Default.Finish(t, err, time.Now())
		if err != nil {
			log.Printf("[mountwatch] %s: gc failed: %v", store.Name, err)
		}
	}

	if n := len(jm.SyncJobs.List()); n > 0 {
		log.Printf("[mountwatch] %s: %d sync job(s) not auto-run on mount (sync execution not yet implemented)", store.Name, n)
	}
}

func humanizeDur(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
