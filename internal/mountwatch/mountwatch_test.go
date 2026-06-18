package mountwatch

import (
	"testing"
	"time"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func TestMountedNow(t *testing.T) {
	cases := []struct {
		name             string
		known, prev, cur bool
		want             bool
	}{
		{"first observation, mounted", false, false, true, false}, // boot prime, no run
		{"first observation, unmounted", false, false, false, false},
		{"unmounted -> mounted", true, false, true, true}, // the rotation event
		{"stayed mounted", true, true, true, false},
		{"mounted -> unmounted", true, true, false, false},
		{"stayed unmounted", true, false, false, false},
	}
	for _, c := range cases {
		if got := mountedNow(c.known, c.prev, c.cur); got != c.want {
			t.Errorf("%s: mountedNow(%v,%v,%v)=%v want %v", c.name, c.known, c.prev, c.cur, got, c.want)
		}
	}
}

func TestStaleDecision(t *testing.T) {
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	threshold := 7 * 24 * time.Hour

	// Never seen: zero time is not stale (a brand-new removable disk).
	if alert, _ := staleDecision(time.Time{}, now, threshold, false); alert {
		t.Error("zero last-seen should not alert")
	}

	// Seen recently: not stale.
	if alert, nowAlerted := staleDecision(now.Add(-2*24*time.Hour), now, threshold, false); alert || nowAlerted {
		t.Errorf("2 days < threshold should not alert, got alert=%v nowAlerted=%v", alert, nowAlerted)
	}

	// Stale and not yet alerted: alert and mark.
	stale := now.Add(-8 * 24 * time.Hour)
	if alert, nowAlerted := staleDecision(stale, now, threshold, false); !alert || !nowAlerted {
		t.Errorf("8 days > threshold should alert, got alert=%v nowAlerted=%v", alert, nowAlerted)
	}

	// Stale but already alerted: dedup (no new alert, stays marked).
	if alert, nowAlerted := staleDecision(stale, now, threshold, true); alert || !nowAlerted {
		t.Errorf("already-alerted stale should dedup, got alert=%v nowAlerted=%v", alert, nowAlerted)
	}
}

func newTestWatcher(stores []ds.Config) *Watcher {
	return &Watcher{
		interval:       DefaultInterval,
		staleThreshold: 7 * 24 * time.Hour,
		mounted:        map[string]bool{},
		alerted:        map[string]bool{},
		listStores:     func() []ds.Config { return stores },
		markSeen:       func(string, time.Time) error { return nil },
		listNotifications: func() []cfg.Notification {
			return []cfg.Notification{{Name: "n", Type: "webhook", Endpoint: "x", Enabled: true}}
		},
		isMounted: func(string) bool { return false },
		runJobs:   func(ds.Config) {},
		notify:    func(_, _ string, _ bool, _, _ string) error { return nil },
	}
}

func TestScanRunsJobsOnlyOnMountTransition(t *testing.T) {
	stores := []ds.Config{{Name: "usb", Path: "/mnt/usb", Removable: true}}
	w := newTestWatcher(stores)

	var runs int
	w.runJobs = func(ds.Config) { runs++ }
	now := time.Now()

	// First scan: unmounted. No run.
	w.isMounted = func(string) bool { return false }
	w.scan(now)
	if runs != 0 {
		t.Fatalf("unmounted first scan should not run jobs, got %d", runs)
	}

	// Disk appears: one run on the transition.
	w.isMounted = func(string) bool { return true }
	w.scan(now)
	if runs != 1 {
		t.Fatalf("mount transition should run jobs once, got %d", runs)
	}

	// Still mounted: no further runs.
	w.scan(now)
	if runs != 1 {
		t.Fatalf("staying mounted should not re-run, got %d", runs)
	}
}

func TestScanBootPrimeDoesNotRun(t *testing.T) {
	stores := []ds.Config{{Name: "usb", Path: "/mnt/usb", Removable: true}}
	w := newTestWatcher(stores)
	var runs int
	w.runJobs = func(ds.Config) { runs++ }
	w.isMounted = func(string) bool { return true } // already mounted at boot

	w.scan(time.Now())
	if runs != 0 {
		t.Fatalf("already-mounted disk at boot should not run jobs, got %d", runs)
	}
}

func TestScanSkipsNonRemovable(t *testing.T) {
	stores := []ds.Config{{Name: "fixed", Path: "/mnt/fixed", Removable: false}}
	w := newTestWatcher(stores)
	var seen int
	w.markSeen = func(string, time.Time) error { seen++; return nil }
	w.isMounted = func(string) bool { return true }
	w.scan(time.Now())
	if seen != 0 {
		t.Fatalf("non-removable datastore should be ignored, got markSeen calls=%d", seen)
	}
}

func TestScanAlertsOnStaleAndDedups(t *testing.T) {
	stale := time.Now().Add(-10 * 24 * time.Hour)
	stores := []ds.Config{{Name: "usb", Path: "/mnt/usb", Removable: true, LastSeen: &stale}}
	w := newTestWatcher(stores)

	var alerts int
	w.notify = func(_, _ string, _ bool, _, _ string) error { alerts++; return nil }
	w.isMounted = func(string) bool { return false } // disk absent, last seen 10d ago

	w.scan(time.Now())
	if alerts != 1 {
		t.Fatalf("stale disk should alert once, got %d", alerts)
	}
	// Second scan while still stale: deduped, no new alert.
	w.scan(time.Now())
	if alerts != 1 {
		t.Fatalf("stale alert should dedup, got %d total", alerts)
	}
}

func TestScanClearsAlertWhenDiskReturns(t *testing.T) {
	stale := time.Now().Add(-10 * 24 * time.Hour)
	stores := []ds.Config{{Name: "usb", Path: "/mnt/usb", Removable: true, LastSeen: &stale}}
	w := newTestWatcher(stores)
	var alerts int
	w.notify = func(_, _ string, _ bool, _, _ string) error { alerts++; return nil }

	w.isMounted = func(string) bool { return false }
	w.scan(time.Now()) // alerts -> 1
	w.isMounted = func(string) bool { return true }
	w.scan(time.Now()) // disk back: clears the alert dedup flag
	w.isMounted = func(string) bool { return false }
	w.scan(time.Now()) // gone again: should alert afresh
	if alerts != 2 {
		t.Fatalf("alert should re-fire after the disk returned and left again, got %d", alerts)
	}
}
