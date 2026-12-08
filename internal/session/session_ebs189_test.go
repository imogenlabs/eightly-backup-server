package session

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// cleanDatastore leaves the manager's datastore with a built-in cleanup that
// found nothing to do, so any later change shows up as "not clean".
func cleanDatastore(t *testing.T, dir string) {
	t.Helper()
	if err := bkp.NewChunkStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	// A live upload's folder is set aside while this cleanup runs. The cleanup
	// is not told about the upload, and since EBS-219 it looks at groups with
	// no retention, so it would count the folder as a young unfinished upload
	// and not mark the datastore clean. Moving it back by hand is nothing the
	// change counter sees.
	groups, aside := filepath.Join(dir, "vm"), filepath.Join(t.TempDir(), "vm")
	moved := os.Rename(groups, aside) == nil
	_, err := bkp.RunCleanup(dir, nil)
	if moved {
		if rerr := os.Rename(aside, groups); rerr != nil {
			t.Fatal(rerr)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bkp.CleanSince(dir); !ok {
		t.Fatal("setup: the datastore is not clean")
	}
}

func wantNotClean(t *testing.T, dir, why string) {
	t.Helper()
	if _, ok := bkp.CleanSince(dir); ok {
		t.Fatalf("%s: the datastore still counts as clean", why)
	}
}

func TestEBS189_SessionStartCountsAsAChange(t *testing.T) {
	sm, dir := testSessionManager(t)
	cleanDatastore(t, dir)
	s, err := sm.Create("teststore", "vm", "100", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wantNotClean(t, dir, "after a session started")
	if s.StorePath != dir {
		t.Errorf("StorePath = %q, want %q", s.StorePath, dir)
	}
}

// AC12: a start that fails after its folder exists still moves the counter.
func TestEBS189_FailedSessionStartCountsAsAChange(t *testing.T) {
	sm, dir := testSessionManager(t)
	cleanDatastore(t, dir)
	// Take the chunk store away and leave a dangling link in its place: the
	// snapshot folder is made, then the chunk store cannot be set up.
	if err := os.RemoveAll(filepath.Join(dir, ".chunks")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, ".chunks")); err != nil {
		t.Fatal(err)
	}
	before := bkp.ChangeGeneration(dir)
	if _, err := sm.Create("teststore", "vm", "100", time.Now()); err == nil {
		t.Fatal("the start was meant to fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "vm", "100")); err != nil {
		t.Fatalf("the folder was meant to exist before the failure: %v", err)
	}
	if bkp.ChangeGeneration(dir) == before {
		t.Fatal("a start that failed after making its folder did not move the counter")
	}
}

func TestEBS189_FinishCancelAndExpiryCountAsChanges(t *testing.T) {
	cases := map[string]func(sm *SessionManager, s *BackupSession){
		"finish": func(sm *SessionManager, s *BackupSession) { _, _ = sm.Finish(s.ID) },
		"cancel": func(sm *SessionManager, s *BackupSession) { _ = sm.Cancel(s.ID) },
		"idle expiry": func(sm *SessionManager, s *BackupSession) {
			sm.expireIdle(time.Now().Add(sm.timeout + time.Hour))
		},
	}
	for name, act := range cases {
		t.Run(name, func(t *testing.T) {
			sm, dir := testSessionManager(t)
			s, err := sm.Create("teststore", "vm", "100", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			// Cleaned after the start, so only the call under test can undo it.
			cleanDatastore(t, dir)
			act(sm, s)
			wantNotClean(t, dir, name)
		})
	}
}

// The calls use the folder the session started on, not a lookup by name.
func TestEBS189_CancelUsesTheStorePathTheSessionStartedOn(t *testing.T) {
	sm, dir := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cleanDatastore(t, dir)
	sm.stores = nil // a name lookup would now panic
	if err := sm.Cancel(s.ID); err != nil {
		t.Fatal(err)
	}
	wantNotClean(t, dir, "cancel")
}
