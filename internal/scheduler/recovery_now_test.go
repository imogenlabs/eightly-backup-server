package scheduler

import (
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// Test restore now: runs a check at once, whatever the schedule, records it,
// and does not start a second run of the same datastore while one is going.
func TestRunRecoveryCheckNowChecksAtOnceAndOnlyOnce(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	store.RecoveryCheck = ds.RecoveryCheckOff // the button works even with the schedule off
	addSignedBackup(t, store.Path, "laptop", "2026-05-02T10:00:00Z", map[string][]byte{
		"docs/a.txt": []byte("hello world"),
	})

	key := store.Name + ":recovery-check"
	s.mu.Lock()
	s.running[key] = true // a run already going
	s.mu.Unlock()
	if s.RunRecoveryCheckNow(store) {
		t.Fatal("a second run started while one was going")
	}
	s.mu.Lock()
	delete(s.running, key)
	s.mu.Unlock()

	if !s.RunRecoveryCheckNow(store) {
		t.Fatal("test restore now did not start")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		busy := s.running[key]
		s.mu.Unlock()
		if !busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("test restore now did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	checks, err := bkp.ListChecks(store.Path, "host", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Outcome != bkp.CheckOutcomeAllCameBack {
		t.Fatalf("checks = %+v, want one all_came_back record", checks)
	}
}
