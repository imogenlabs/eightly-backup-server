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
	// Make sure Finish has started and claimed the session before checking
	// that it waits, so the test cannot pass by Finish simply running late.
	for deadline := time.Now().Add(5 * time.Second); !s.isFinishing(); {
		if time.Now().After(deadline) {
			t.Fatal("Finish never claimed the session")
		}
		time.Sleep(time.Millisecond)
	}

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

func TestFinish_StalledUploadReopensTheSession(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	old := finishWait
	finishWait = 50 * time.Millisecond
	t.Cleanup(func() { finishWait = old })

	if !s.BeginWrite() {
		t.Fatal("upload refused on an open session")
	}
	if _, err := sm.Finish(s.ID); !errors.Is(err, ErrUploadsBusy) {
		t.Fatalf("Finish with a stalled upload: want ErrUploadsBusy, got %v", err)
	}
	if sm.Get(s.ID) == nil {
		t.Fatal("the session was dropped instead of reopened")
	}
	if !s.BeginWrite() {
		t.Fatal("the reopened session refuses uploads")
	}
	s.EndWrite()
	s.EndWrite()
	if _, err := sm.Finish(s.ID); err != nil {
		t.Fatalf("Finish after the upload ended: %v", err)
	}
}

// Cancel and Finish racing on one session: whichever wins, the outcome must be
// consistent. A Cancel that reports success must never be followed by a
// manifest, and the session must end up gone either way.
func TestFinishAndCancelRaceConsistently(t *testing.T) {
	sm, _ := testSessionManager(t)
	base := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 200; i++ {
		s, err := sm.Create("teststore", "vm", "100", base.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var finishErr, cancelErr error
		wg.Add(2)
		go func() { defer wg.Done(); _, finishErr = sm.Finish(s.ID) }()
		go func() { defer wg.Done(); cancelErr = sm.Cancel(s.ID) }()
		wg.Wait()
		_, statErr := os.Stat(filepath.Join(s.SnapDir, "index.json"))
		manifest := statErr == nil
		if cancelErr == nil && manifest {
			t.Fatalf("run %d: Cancel succeeded and a manifest was still written (Finish err %v)", i, finishErr)
		}
		if finishErr == nil && !manifest {
			t.Fatalf("run %d: Finish succeeded without a manifest (Cancel err %v)", i, cancelErr)
		}
		if sm.Get(s.ID) != nil {
			t.Fatalf("run %d: session still registered", i)
		}
	}
}

// A Cancel that arrives the moment after Finish finds the session must not
// slip in before Finish claims it (CodeRabbit on #152). Finish is held before
// it builds the manifest, so the Cancel's answer is read while the session is
// certainly still registered and finishing.
func TestCancelRightAfterFinishFindsTheSession(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	cancelled := make(chan error, 1)
	afterLookup = func() {
		go func() { cancelled <- sm.Cancel(s.ID) }()
		// Give the Cancel time to run if nothing holds it back.
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { afterLookup = nil })
	held, release := holdFinish(t)

	done := make(chan error, 1)
	go func() {
		_, err := sm.Finish(s.ID)
		done <- err
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("Finish ended before the manifest hold: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Finish never reached the manifest hold")
	}
	if cancelErr := <-cancelled; !errors.Is(cancelErr, ErrFinishing) {
		t.Fatalf("Cancel during Finish: want ErrFinishing, got %v", cancelErr)
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.SnapDir, "index.json")); err != nil {
		t.Fatalf("no manifest after Finish: %v", err)
	}
}

// A Finish that gives up, then a late upload ending and a new one starting,
// must not panic (CodeRabbit on #154: sync.WaitGroup reuse).
func TestFinishTimeoutThenNewUploadsDoNotPanic(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	old := finishWait
	finishWait = 20 * time.Millisecond
	t.Cleanup(func() { finishWait = old })
	for i := 0; i < 50; i++ {
		if !s.BeginWrite() {
			t.Fatal("upload refused on an open session")
		}
		if _, err := sm.Finish(s.ID); !errors.Is(err, ErrUploadsBusy) {
			t.Fatalf("round %d: want ErrUploadsBusy, got %v", i, err)
		}
		s.EndWrite()
		if !s.BeginWrite() {
			t.Fatal("reopened session refuses uploads")
		}
		s.EndWrite()
	}
	if _, err := sm.Finish(s.ID); err != nil {
		t.Fatalf("final Finish: %v", err)
	}
}

// While an upload is still writing, neither Cancel nor idle expiry may release
// the snapshot (CodeRabbit on #154).
func TestUploadInProgressKeepsTheSnapshotReserved(t *testing.T) {
	sm, _ := testSessionManager(t)
	bt := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatal(err)
	}
	if !s.BeginWrite() {
		t.Fatal("upload refused on an open session")
	}
	if err := sm.Cancel(s.ID); !errors.Is(err, ErrUploadsBusy) {
		t.Fatalf("Cancel during an upload: want ErrUploadsBusy, got %v", err)
	}
	sm.expireIdle(time.Now().Add(365 * 24 * time.Hour))
	if sm.Get(s.ID) == nil {
		t.Fatal("idle expiry released a snapshot with an upload in progress")
	}
	if _, err := sm.Create("teststore", "vm", "100", bt); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("second session during an upload: want ErrSnapshotExists, got %v", err)
	}
	s.EndWrite()
	if err := sm.Cancel(s.ID); err != nil {
		t.Fatalf("Cancel after the upload ended: %v", err)
	}
}

// An upload that looked the session up just before a Cancel must not start
// writing once the Cancel has taken it (CodeRabbit on #154).
func TestNoUploadStartsAfterCancel(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	looked := sm.Get(s.ID) // the upload handler's lookup
	if err := sm.Cancel(s.ID); err != nil {
		t.Fatal(err)
	}
	if looked.BeginWrite() {
		t.Fatal("an upload was admitted into a cancelled session")
	}
}

// Cancel removes the folder before it lets the snapshot go, so a new session
// for the same snapshot never gets a folder that is about to be deleted.
func TestCancelHoldsTheSnapshotUntilItsFolderIsGone(t *testing.T) {
	sm, _ := testSessionManager(t)
	bt := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.Cancel(s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.SnapDir); !os.IsNotExist(err) {
		t.Fatalf("folder still there after Cancel: %v", err)
	}
	n, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatalf("new session after Cancel: %v", err)
	}
	if _, err := os.Stat(n.SnapDir); err != nil {
		t.Fatalf("the new session's folder is missing: %v", err)
	}
}

// A removal is claimed once: a second Cancel, or a Finish, on a session being
// removed is refused (CodeRabbit on #154).
func TestRemovalIsClaimedOnce(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 3, 5, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.claimRemoval(); err != nil {
		t.Fatal(err)
	}
	if err := s.claimRemoval(); !errors.Is(err, ErrSessionGone) {
		t.Fatalf("second removal claim: want ErrSessionGone, got %v", err)
	}
	if err := sm.Cancel(s.ID); !errors.Is(err, ErrSessionGone) {
		t.Fatalf("Cancel on a session being removed: want ErrSessionGone, got %v", err)
	}
	if _, err := sm.Finish(s.ID); !errors.Is(err, ErrSessionGone) {
		t.Fatalf("Finish on a session being removed: want ErrSessionGone, got %v", err)
	}
}
