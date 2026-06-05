package scheduler

import (
	"testing"
	"time"
)

func TestDue(t *testing.T) {
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	if !due("", now) {
		t.Error("empty next_run should be due (first run)")
	}
	if !due("not-a-time", now) {
		t.Error("unparseable next_run should be treated as due")
	}
	if !due(now.Add(-time.Minute).Format(time.RFC3339), now) {
		t.Error("past next_run should be due")
	}
	if due(now.Add(time.Hour).Format(time.RFC3339), now) {
		t.Error("future next_run should NOT be due")
	}
	if !due(now.Format(time.RFC3339), now) {
		t.Error("next_run == now should be due")
	}
}

func TestScheduleInterval(t *testing.T) {
	cases := map[string]time.Duration{
		"hourly":  time.Hour,
		"daily":   24 * time.Hour,
		"weekly":  7 * 24 * time.Hour,
		"monthly": 30 * 24 * time.Hour,
		"":        24 * time.Hour, // default
		"bogus":   24 * time.Hour,
	}
	for in, want := range cases {
		if got := scheduleInterval(in); got != want {
			t.Errorf("scheduleInterval(%q)=%s want %s", in, got, want)
		}
	}
}

func TestAdvance(t *testing.T) {
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	next := advance("hourly", now)
	parsed, err := time.Parse(time.RFC3339, next)
	if err != nil {
		t.Fatalf("advance produced unparseable time: %v", err)
	}
	if !parsed.Equal(now.Add(time.Hour)) {
		t.Errorf("hourly advance = %s, want %s", parsed, now.Add(time.Hour))
	}
	// After advancing, the new next_run is in the future -> not due.
	if due(next, now) {
		t.Error("freshly advanced next_run should not be immediately due")
	}
}
