// Package watchdog alerts when a backup group goes stale — i.e. an expected
// backup window passes with no new snapshot. Since EBS receives backups rather
// than running them, a missed/failed backup shows up as a group that hasn't
// gained a snapshot, which this catches.
package watchdog

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/notify"
)

const (
	DefaultInterval  = 30 * time.Minute
	DefaultThreshold = 24 * time.Hour
)

type Watchdog struct {
	dsMgr     *ds.Manager
	cfgMgr    *cfg.Manager
	interval  time.Duration
	threshold time.Duration
	alerted   map[string]bool // group key -> already alerted (dedup until it recovers)

	// seen is the last listing of each datastore's backup groups, by path. It
	// is taken again only when the datastore's change counter has moved, so an
	// idle datastore is not listed every round and its drives are left alone.
	seen map[string]listing
	list func(path string) ([]ds.BackupGroup, error)

	notify func(dsName string, g ds.BackupGroup, age time.Duration)
}

type listing struct {
	gen    uint64
	groups []ds.BackupGroup
}

func New(dsMgr *ds.Manager, cfgMgr *cfg.Manager) *Watchdog {
	w := &Watchdog{
		dsMgr: dsMgr, cfgMgr: cfgMgr,
		interval: DefaultInterval, threshold: DefaultThreshold,
		alerted: map[string]bool{},
		seen:    map[string]listing{},
		list:    ds.ListContentChecked,
	}
	w.notify = w.fire
	return w
}

// Start runs the scan loop until ctx is cancelled.
func (w *Watchdog) Start(ctx context.Context) {
	log.Printf("[watchdog] started (interval %s, stale threshold %s)", w.interval, w.threshold)
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.scan(time.Now())
		}
	}
}

func (w *Watchdog) scan(now time.Time) {
	for _, store := range w.dsMgr.List() {
		// Read before listing: a backup that lands while the folders are being
		// listed moves the counter and is picked up next round.
		gen := bkp.ChangeGeneration(store.Path)
		l, ok := w.seen[store.Path]
		// A kept listing is never the grounds for an alert: before a group is
		// first reported stale the folders are listed again, in case the
		// listing was taken while that group's newest backup was still being
		// finished.
		if !ok || l.gen != gen || w.wouldAlert(store.Name, l.groups, now) {
			groups, err := w.list(store.Path)
			var partial *ds.IncompleteListing
			switch {
			case errors.As(err, &partial):
				// A folder could not be read: the groups in it are missing or
				// have no last backup time, and an unchanged counter would keep
				// them that way. Warn from what could be read, keep nothing, and
				// list again next round.
				delete(w.seen, store.Path)
				l = listing{gen: gen, groups: groups}
			case err != nil:
				delete(w.seen, store.Path)
				continue
			default:
				l = listing{gen: gen, groups: groups}
				w.seen[store.Path] = l
			}
		}
		for _, g := range l.groups {
			key := store.Name + "/" + g.BackupType + "/" + g.BackupID
			alert, nowAlerted := staleDecision(g.LastBackup, now, w.threshold, w.alerted[key])
			if alert {
				w.notify(store.Name, g, now.Sub(g.LastBackup))
			}
			if nowAlerted {
				w.alerted[key] = true
			} else {
				delete(w.alerted, key) // recovered — allow a future re-alert
			}
		}
	}
}

// wouldAlert reports whether any of these groups would raise a new alert now.
func (w *Watchdog) wouldAlert(dsName string, groups []ds.BackupGroup, now time.Time) bool {
	for _, g := range groups {
		key := dsName + "/" + g.BackupType + "/" + g.BackupID
		if alert, _ := staleDecision(g.LastBackup, now, w.threshold, w.alerted[key]); alert {
			return true
		}
	}
	return false
}

// staleDecision is the pure, testable core: should we alert now, and is the
// group currently in an alerted state?
func staleDecision(lastBackup, now time.Time, threshold time.Duration, alreadyAlerted bool) (alert, nowAlerted bool) {
	stale := !lastBackup.IsZero() && now.Sub(lastBackup) > threshold
	if !stale {
		return false, false
	}
	return !alreadyAlerted, true
}

func (w *Watchdog) fire(dsName string, g ds.BackupGroup, age time.Duration) {
	subject := fmt.Sprintf("Backup stale: %s/%s", g.BackupType, g.BackupID)
	body := fmt.Sprintf("Datastore %q group %s/%s has had no new backup in %s (last backup %s). Check the source — its backup may be failing.",
		dsName, g.BackupType, g.BackupID, humanizeDur(age), g.LastBackup.UTC().Format(time.RFC3339))
	var sent int
	for _, n := range w.cfgMgr.Notifications.List() {
		if !n.Enabled {
			continue
		}
		if err := notify.Send(n.Type, n.Endpoint, n.AllowPrivate, subject, body); err != nil {
			log.Printf("[watchdog] alert to %q failed: %v", n.Name, err)
			continue
		}
		sent++
	}
	log.Printf("[watchdog] %s — alerted %d target(s)", subject, sent)
}

func humanizeDur(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	return fmt.Sprintf("%dh", hours)
}
