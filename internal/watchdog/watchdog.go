// Package watchdog alerts when a backup group goes stale — i.e. an expected
// backup window passes with no new snapshot. Since EBS receives backups rather
// than running them, a missed/failed backup shows up as a group that hasn't
// gained a snapshot, which this catches.
package watchdog

import (
	"context"
	"fmt"
	"log"
	"time"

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
}

func New(dsMgr *ds.Manager, cfgMgr *cfg.Manager) *Watchdog {
	return &Watchdog{
		dsMgr: dsMgr, cfgMgr: cfgMgr,
		interval: DefaultInterval, threshold: DefaultThreshold,
		alerted: map[string]bool{},
	}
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
		groups, err := ds.ListContent(store.Path)
		if err != nil {
			continue
		}
		for _, g := range groups {
			key := store.Name + "/" + g.BackupType + "/" + g.BackupID
			alert, nowAlerted := staleDecision(g.LastBackup, now, w.threshold, w.alerted[key])
			if alert {
				w.fire(store.Name, g, now.Sub(g.LastBackup))
			}
			if nowAlerted {
				w.alerted[key] = true
			} else {
				delete(w.alerted, key) // recovered — allow a future re-alert
			}
		}
	}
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
