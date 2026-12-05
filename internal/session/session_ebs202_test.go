package session

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// finishedSnapshot creates a session, finishes it, and returns its folder.
func finishedSnapshot(t *testing.T, sm *SessionManager, bt time.Time) string {
	t.Helper()
	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := sm.Finish(s.ID); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.SnapDir, "index.json")); err != nil {
		t.Fatalf("no index.json after Finish: %v", err)
	}
	return s.SnapDir
}

func TestCreate_RefusesFinishedSnapshot(t *testing.T) {
	sm, _ := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	finishedSnapshot(t, sm, bt)

	if _, err := sm.Create("teststore", "vm", "100", bt); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("want ErrSnapshotExists, got %v", err)
	}
}

func TestCancelSecondSession_KeepsFinishedBackup(t *testing.T) {
	sm, _ := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	dir := finishedSnapshot(t, sm, bt)

	// The retry is refused, and nothing a failed retry does may touch the backup.
	if _, err := sm.Create("teststore", "vm", "100", bt); err == nil {
		t.Fatal("second Create on a finished snapshot succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
		t.Fatalf("finished backup lost its index.json: %v", err)
	}
}

func TestCreate_RefusesConcurrentSameSnapshot(t *testing.T) {
	sm, _ := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	a, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sm.Create("teststore", "vm", "100", bt); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("want ErrSnapshotExists, got %v", err)
	}
	// Session A's folder survives the refused attempt, and A can still cancel.
	if _, err := os.Stat(a.SnapDir); err != nil {
		t.Fatalf("A's folder gone: %v", err)
	}
	if err := sm.Cancel(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.SnapDir); !os.IsNotExist(err) {
		t.Fatalf("A's own folder should be removed on cancel, stat err=%v", err)
	}
}

func TestCancel_NeverRemovesFolderWithManifest(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	idx := filepath.Join(s.SnapDir, "index.json")
	if err := os.WriteFile(idx, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sm.Cancel(s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(idx); err != nil {
		t.Fatalf("Cancel removed a folder holding index.json: %v", err)
	}
}

func TestCancel_LeavesFolderItDidNotCreate(t *testing.T) {
	sm, dir := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	leftover := filepath.Join(dir, "vm", "100", bt.Format("2006-01-02T15:04:05Z"))
	if err := os.MkdirAll(leftover, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(leftover, "keep.me")
	if err := os.WriteFile(marker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.Cancel(s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("Cancel removed a folder the session did not create: %v", err)
	}
}

func TestExpiry_NeverRemovesFolderWithManifest(t *testing.T) {
	sm, _ := testSessionManager(t)
	sm.timeout = time.Nanosecond
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	idx := filepath.Join(s.SnapDir, "index.json")
	if err := os.WriteFile(idx, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	sm.expireIdle(time.Now().Add(time.Hour))
	if sm.ActiveCount() != 0 {
		t.Fatal("session should have expired")
	}
	if _, err := os.Stat(idx); err != nil {
		t.Fatalf("expiry removed a finished backup: %v", err)
	}
}

func TestExpiry_RemovesOwnUnfinishedFolder(t *testing.T) {
	sm, _ := testSessionManager(t)
	sm.timeout = time.Nanosecond
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	sm.expireIdle(time.Now().Add(time.Hour))
	if _, err := os.Stat(s.SnapDir); !os.IsNotExist(err) {
		t.Fatalf("expired session's own folder should be gone, stat err=%v", err)
	}
}

func TestFinish_RefusesToReplaceManifest(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	idx := filepath.Join(s.SnapDir, "index.json")
	if err := os.WriteFile(idx, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := sm.Finish(s.ID); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("want ErrSnapshotExists, got %v", err)
	}
	got, _ := os.ReadFile(idx)
	if string(got) != "original" {
		t.Fatalf("index.json was replaced: %q", got)
	}
}
