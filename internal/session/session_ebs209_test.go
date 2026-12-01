package session

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// holdFinish makes the next Finish stop after its uploads have drained and
// before its manifest is built. It returns a channel that is closed once Finish
// is held there, and a function that lets it carry on.
func holdFinish(t *testing.T) (held <-chan struct{}, release func()) {
	t.Helper()
	reached := make(chan struct{})
	gate := make(chan struct{})
	beforeManifest = func() {
		close(reached)
		<-gate
	}
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() {
		release()
		beforeManifest = nil
	})
	return reached, release
}

func TestFinish_HoldsSnapshotUntilManifest(t *testing.T) {
	sm, _ := testSessionManager(t)
	bt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatal(err)
	}
	held, release := holdFinish(t)

	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		_, err := sm.Finish(s.ID)
		done <- result{err}
	}()
	select {
	case <-held:
	case r := <-done:
		t.Fatalf("Finish ran to the end (err %v) without stopping between closing the session and writing the manifest", r.err)
	case <-time.After(5 * time.Second):
		t.Fatal("Finish never reached the point before the manifest is built")
	}

	// The window the review found: no manifest yet. Nothing may get in.
	if _, err := os.Stat(filepath.Join(s.SnapDir, "index.json")); err == nil {
		t.Fatal("manifest already written while Finish is held")
	}
	if _, err := sm.Create("teststore", "vm", "100", bt); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("second session during Finish: want ErrSnapshotExists, got %v", err)
	}
	if s.BeginWrite() {
		t.Fatal("upload admitted while the session is finishing")
	}
	if err := sm.Cancel(s.ID); !errors.Is(err, ErrFinishing) {
		t.Fatalf("Cancel during Finish: want ErrFinishing, got %v", err)
	}
	if _, err := sm.Finish(s.ID); !errors.Is(err, ErrFinishing) {
		t.Fatalf("second Finish: want ErrFinishing, got %v", err)
	}
	if !slices.Contains(sm.ActiveSnapDirs(), s.SnapDir) {
		t.Fatal("finishing snapshot dropped out of ActiveSnapDirs, so GC and prune would no longer protect it")
	}
	sm.expireIdle(time.Now().Add(365 * 24 * time.Hour))
	if sm.Get(s.ID) == nil {
		t.Fatal("idle cleanup removed a finishing session")
	}

	release()
	if r := <-done; r.err != nil {
		t.Fatalf("Finish: %v", r.err)
	}
	if _, err := os.Stat(filepath.Join(s.SnapDir, "index.json")); err != nil {
		t.Fatalf("no manifest after Finish: %v", err)
	}
	if sm.Get(s.ID) != nil {
		t.Fatal("session still registered after Finish")
	}
	if _, err := sm.Create("teststore", "vm", "100", bt); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("after Finish: want ErrSnapshotExists, got %v", err)
	}
}

func TestFinish_WaitsForUploadInProgress(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !s.BeginWrite() {
		t.Fatal("upload refused on an open session")
	}
	held, release := holdFinish(t)
	defer release()
	done := make(chan error, 1)
	go func() {
		_, err := sm.Finish(s.ID)
		done <- err
	}()

	select {
	case <-held:
		t.Fatal("Finish went on to build the manifest while an upload was still writing")
	case <-time.After(200 * time.Millisecond):
	}
	s.EndWrite()
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("Finish did not continue after the upload ended")
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("Finish: %v", err)
	}
}

func TestFinish_FailureCleansUpLikeCancel(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads the unreadable key")
	}
	sm, storePath := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	// A key that cannot be read makes Finish fail after the manifest is built.
	key := filepath.Join(storePath, ".ebs-key")
	if err := os.WriteFile(key, make([]byte, 32), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(key, 0600) })

	if _, err := sm.Finish(s.ID); err == nil {
		t.Fatal("Finish succeeded with an unreadable datastore key")
	}
	if sm.Get(s.ID) != nil {
		t.Fatal("failed Finish left the session registered")
	}
	if _, err := os.Stat(s.SnapDir); !os.IsNotExist(err) {
		t.Fatalf("failed Finish left its own folder behind (stat err %v)", err)
	}
}
