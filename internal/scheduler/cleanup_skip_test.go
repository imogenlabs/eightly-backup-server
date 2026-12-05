package scheduler

import (
	"os"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

// cleanedStore is a store whose first built-in cleanup has run and found
// nothing to do, the scheduler's clock set to that pass.
func cleanedStore(t *testing.T) (*Scheduler, ds.Config, time.Time) {
	t.Helper()
	s := New(nil, nil, nil)
	store := newStore(t)
	store.Name = t.Name() // the task registry is shared by every test
	start := time.Now()
	s.runCleanup(store)
	if _, ok := bkp.CleanSince(store.Path); !ok {
		t.Fatal("setup: the first pass did not leave the store clean")
	}
	return s, store, start
}

func cleanupTask(store ds.Config) *tasks.Task {
	for _, tk := range tasks.Default.List(store.Name) {
		if tk.Type == "cleanup" {
			tk := tk
			return &tk
		}
	}
	return nil
}

func lastPass(store ds.Config) *time.Time {
	st, _ := bkp.LoadState(store.Path)
	if st == nil {
		return nil
	}
	return st.LastBuiltinCleanup
}

// waitForPass waits until a full built-in pass newer than prev has recorded
// itself in the datastore's state file.
func waitForPass(t *testing.T, store ds.Config, prev *time.Time) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if at := lastPass(store); at != nil && (prev == nil || at.After(*prev)) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the full pass never finished")
}

// AC1, AC6: a due pass on a clean store reads nothing on it, and is not due
// again on the next tick.
func TestDueCleanupOnACleanStoreIsSkippedWithoutTouchingTheStore(t *testing.T) {
	s, store, start := cleanedStore(t)
	// With the datastore gone from under the scheduler, anything that opened a
	// file on it would fail loudly or recreate it.
	away := store.Path + ".away"
	if err := os.Rename(store.Path, away); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Rename(away, store.Path) })

	due := start.Add(25 * time.Hour)
	s.maybeCleanup(store, due)

	time.Sleep(300 * time.Millisecond) // a full pass would have started by now
	tk := cleanupTask(store)
	if tk == nil || tk.Status != tasks.StatusDone || !strings.HasPrefix(tk.Stage, "Cleanup skipped: nothing changed since ") {
		t.Fatalf("the skip was not reported: %+v", tk)
	}
	if _, err := os.Stat(store.Path); !os.IsNotExist(err) {
		t.Fatalf("something recreated the datastore folder: %v", err)
	}
	if _, ok := bkp.SkippedSince(store.Path); !ok {
		t.Fatal("the skip is not reported by the status accessor")
	}
	if s.cleanupDueFor(store, due.Add(DefaultInterval)) {
		t.Fatal("a skipped pass came due again on the next tick")
	}
	if !s.cleanupDueFor(store, due.Add(25*time.Hour)) {
		t.Fatal("a skipped pass never comes due again")
	}
}

// AC2: any change makes the next due pass run in full.
func TestDueCleanupAfterAChangeRunsInFull(t *testing.T) {
	s, store, start := cleanedStore(t)
	prev := lastPass(store)
	bkp.MarkChanged(store.Path)
	s.maybeCleanup(store, start.Add(25*time.Hour))
	waitForPass(t, store, prev)
	if _, ok := bkp.SkippedSince(store.Path); ok {
		t.Fatal("a full pass is still reported as skipped")
	}
}

// AC3: after a restart nothing is known to be clean, so the first pass runs.
func TestFirstCleanupAfterARestartRunsInFull(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)
	if _, ok := bkp.CleanSince(store.Path); ok {
		t.Fatal("a store this process never cleaned counts as clean")
	}
	s.maybeCleanup(store, time.Now())
	waitForPass(t, store, nil)
	// The clean mark is recorded just after the report.
	for i := 0; i < 500; i++ {
		if _, ok := bkp.CleanSince(store.Path); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the full pass did not leave the store clean")
}

// AC5: the store's schedule sets the cadence.
func TestCleanupHonoursTheStoresSchedule(t *testing.T) {
	s, store, start := cleanedStore(t)
	if s.cleanupDueFor(store, start.Add(2*time.Hour)) {
		t.Fatal("a daily store is due after two hours")
	}
	hourly := store
	hourly.CleanupSchedule = "hourly"
	if !s.cleanupDueFor(hourly, start.Add(2*time.Hour)) {
		t.Fatal("an hourly store is not due after two hours")
	}
	weekly := store
	weekly.CleanupSchedule = "weekly"
	if s.cleanupDueFor(weekly, start.Add(25*time.Hour)) {
		t.Fatal("a weekly store is due after a day")
	}
	if !s.cleanupDueFor(weekly, start.Add(8*24*time.Hour)) {
		t.Fatal("a weekly store is not due after eight days")
	}
}

// AC6: the state file is read once per name and path, then kept in memory.
func TestCleanupTimeIsReadFromTheStateFileOnce(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)
	if _, err := bkp.RunCleanup(store.Path, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if s.cleanupDueFor(store, now) {
		t.Fatal("a pass an instant ago is due")
	}
	// Delete the state file: a second read would now find nothing and say "due".
	if err := os.Remove(store.Path + "/.ebs-state.json"); err != nil {
		t.Fatal(err)
	}
	if s.cleanupDueFor(store, now.Add(time.Minute)) {
		t.Fatal("the state file was read again on a later tick")
	}
	// The same name at another path is a different datastore: read afresh.
	other := store
	other.Path = newStore(t).Path
	if !s.cleanupDueFor(other, now.Add(time.Minute)) {
		t.Fatal("a datastore never cleaned is not due")
	}
}

// A removable disk that is not connected is neither read nor remembered.
func TestADisconnectedRemovableDiskIsNeitherReadNorCached(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)
	store.Removable = true
	s.present = func(string) bool { return false }
	if s.cleanupDueFor(store, time.Now()) {
		t.Fatal("a disconnected disk is due")
	}
	if len(s.cleanupLast) != 0 {
		t.Fatal("a disconnected disk was cached")
	}
	s.present = func(string) bool { return true }
	if !s.cleanupDueFor(store, time.Now()) {
		t.Fatal("a connected disk never cleaned is not due")
	}
}

// A removable datastore may be a folder on the disk, not the mount point
// itself. It is judged by whether its chunk store is there.
func TestARemovableDatastoreInAFolderOfItsDiskIsCleaned(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)
	store.Removable = true
	if ds.IsMountpoint(store.Path) {
		t.Skip("the test folder is itself a mount point")
	}
	if !s.cleanupDueFor(store, time.Now()) {
		t.Fatal("a removable datastore that is a plain folder was treated as disconnected")
	}
}

// What this server remembers about a removable disk from before it left says
// nothing about the disk that comes back: its own record is read again.
func TestAReconnectedDiskIsJudgedByItsOwnRecord(t *testing.T) {
	s := New(nil, nil, nil)
	store := newStore(t)
	store.Removable = true
	now := time.Now()
	s.mu.Lock()
	s.cleanupLast[cleanupKey(store)] = &now // a pass, or a skip, a moment ago
	s.mu.Unlock()
	if s.cleanupDueFor(store, now.Add(time.Minute)) {
		t.Fatal("setup: a pass a minute ago is due")
	}
	s.present = func(string) bool { return false }
	s.cleanupDueFor(store, now.Add(2*time.Minute))
	s.present = func(string) bool { return true }
	// The disk's own state file has no cleanup recorded, so it is due.
	if !s.cleanupDueFor(store, now.Add(3*time.Minute)) {
		t.Fatal("a reconnected disk was judged by what the server remembered")
	}
}

// A clean result from before a removable disk left says nothing about the
// disk that comes back.
func TestAReconnectedDiskIsNotSkippedOnAnOldCleanResult(t *testing.T) {
	s, store, _ := cleanedStore(t)
	store.Removable = true
	if _, clean := bkp.CleanSince(store.Path); !clean {
		t.Fatal("setup: the datastore is not clean")
	}
	s.present = func(string) bool { return false }
	s.cleanupDueFor(store, time.Now())
	s.present = func(string) bool { return true }
	s.cleanupDueFor(store, time.Now())
	if _, clean := bkp.CleanSince(store.Path); clean {
		t.Fatal("the clean result from before the disk left still stands")
	}
}

// A disk swapped for another between two looks was never seen away. The
// folder at the path is a different folder, and that is enough.
func TestADiskSwappedBetweenTwoLooksIsNotSkippedOnTheOldCleanResult(t *testing.T) {
	s, store, _ := cleanedStore(t)
	store.Removable = true
	s.cleanupDueFor(store, time.Now()) // first look: this disk
	if _, clean := bkp.CleanSince(store.Path); !clean {
		t.Fatal("setup: looking at the same disk twice made it unclean")
	}
	other, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.diskAt = func(string) os.FileInfo { return other }
	s.cleanupDueFor(store, time.Now())
	if _, clean := bkp.CleanSince(store.Path); clean {
		t.Fatal("the clean result of the disk that was there before still stands")
	}
}

// Disk A, then a look that fails, then disk B: the failed look must not make
// the server forget it last saw A.
func TestAFailedLookDoesNotHideADiskSwap(t *testing.T) {
	s, store, _ := cleanedStore(t)
	store.Removable = true
	s.cleanupDueFor(store, time.Now()) // sees disk A
	s.diskAt = func(string) os.FileInfo { return nil }
	if s.cleanupDueFor(store, time.Now().Add(48*time.Hour)) {
		t.Fatal("cleanup was due on a disk that could not be looked at")
	}
	other, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.diskAt = func(string) os.FileInfo { return other }
	s.cleanupDueFor(store, time.Now())
	if _, clean := bkp.CleanSince(store.Path); clean {
		t.Fatal("disk B was skipped on disk A's clean result")
	}
}
