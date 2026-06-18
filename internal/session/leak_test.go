package session

import (
	"runtime"
	"testing"
	"time"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// TestNewSessionManager_CloseStopsCleanupGoroutine asserts that the background
// cleanup goroutine started by NewSessionManager actually exits when Close is
// called. Before EBS-71 the goroutine blocked forever on the ticker channel with
// no stop signal, leaking one goroutine per constructed manager and (cumulatively
// across the test binary) hanging the backup test packages to their timeout.
func TestNewSessionManager_CloseStopsCleanupGoroutine(t *testing.T) {
	mgr := ds.NewTestManager(ds.TestConfig("teststore", t.TempDir()))

	before := runtime.NumGoroutine()

	// Construct and tear down several managers; if Close did not stop the
	// cleanup goroutine, the count would climb by one per construction.
	const n = 8
	for i := 0; i < n; i++ {
		sm := NewSessionManager(mgr)
		sm.Close()
	}

	// Close blocks until the goroutine returns, so by here they must all be gone.
	// Allow the scheduler a brief moment to retire the stack, then assert we did
	// not accumulate goroutines.
	after := waitForGoroutines(before, 2*time.Second)
	if after > before {
		t.Fatalf("cleanup goroutines leaked: before=%d after=%d (constructed %d managers)", before, after, n)
	}
}

// TestSessionManager_CloseIsIdempotent guards against a panic on double-close.
func TestSessionManager_CloseIsIdempotent(t *testing.T) {
	mgr := ds.NewTestManager(ds.TestConfig("teststore", t.TempDir()))
	sm := NewSessionManager(mgr)
	sm.Close()
	sm.Close() // must not panic or block
}

func waitForGoroutines(target int, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	n := runtime.NumGoroutine()
	for n > target && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		runtime.GC()
		n = runtime.NumGoroutine()
	}
	return n
}
