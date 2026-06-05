package watchdog

import (
	"testing"
	"time"
)

func TestStaleDecision(t *testing.T) {
	now := time.Now()
	thr := 24 * time.Hour

	cases := []struct {
		name          string
		last          time.Time
		already       bool
		wantAlert     bool
		wantNowAlerted bool
	}{
		{"fresh", now.Add(-1 * time.Hour), false, false, false},
		{"stale, not yet alerted", now.Add(-30 * time.Hour), false, true, true},
		{"stale, already alerted (dedup)", now.Add(-30 * time.Hour), true, false, true},
		{"recovered after alert", now.Add(-1 * time.Hour), true, false, false},
		{"zero time (no backups yet)", time.Time{}, false, false, false},
		{"exactly at threshold (not stale)", now.Add(-24 * time.Hour), false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			alert, nowAlerted := staleDecision(c.last, now, thr, c.already)
			if alert != c.wantAlert || nowAlerted != c.wantNowAlerted {
				t.Errorf("got alert=%v nowAlerted=%v, want %v/%v", alert, nowAlerted, c.wantAlert, c.wantNowAlerted)
			}
		})
	}
}

func TestHumanizeDur(t *testing.T) {
	for d, want := range map[time.Duration]string{
		25 * time.Hour:  "1d 1h",
		49 * time.Hour:  "2d 1h",
		5 * time.Hour:   "5h",
		30 * time.Hour:  "1d 6h",
	} {
		if got := humanizeDur(d); got != want {
			t.Errorf("humanizeDur(%v)=%q want %q", d, got, want)
		}
	}
}
