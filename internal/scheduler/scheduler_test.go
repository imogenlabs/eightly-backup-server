package scheduler

import (
	"os"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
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

func TestCleanupDue(t *testing.T) {
	now := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Hour)
	old := now.Add(-24*time.Hour - time.Minute)
	if !cleanupDue(nil, now, 24*time.Hour) {
		t.Error("a store that has never been cleaned must be due")
	}
	if cleanupDue(&recent, now, 24*time.Hour) {
		t.Error("a store cleaned an hour ago must not be due")
	}
	if !cleanupDue(&old, now, 24*time.Hour) {
		t.Error("a store last cleaned past the interval must be due")
	}
	if !cleanupDue(&recent, now.Add(time.Hour), time.Hour) {
		t.Error("an hourly store cleaned two hours ago must be due")
	}
}

func newStore(t *testing.T) ds.Config {
	t.Helper()
	dir := t.TempDir()
	if err := bkp.NewChunkStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	return ds.TestConfig("main", dir)
}

// Cleanup and a pull sync both write to the chunk store; GC must not rebuild
// the index while a sync is between writing a chunk and publishing its snapshot.
func TestCleanupWaitsForASyncOnTheSameStore(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)

	unlock := bkp.LockStore(store.Path)
	done := make(chan struct{})
	go func() { s.runCleanup(store); close(done) }()
	select {
	case <-done:
		t.Fatal("cleanup ran while a sync held the store")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
		// Not the assertion, only a stop for a hung run: the event is done closing.
		t.Fatal("cleanup never ran after the store was released")
	}
}

// If the report cannot be written there is no persisted last-run time, and the
// scheduler must not turn that into a full pass every tick.
func TestCleanupBacksOffWhenItsReportCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	s := New(nil, nil, nil)
	store := newStore(t)
	os.Chmod(store.Path, 0o555)
	t.Cleanup(func() { os.Chmod(store.Path, 0o755) })

	now := time.Now()
	s.runCleanup(store)
	if s.cleanupDueFor(store, now.Add(time.Minute)) {
		t.Error("a pass whose report was lost is due again a minute later")
	}
	if !s.cleanupDueFor(store, now.Add(24*time.Hour+time.Minute)) {
		t.Error("the backoff never ends")
	}
}
