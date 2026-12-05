package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cleanStore is a datastore with one group that keeps its newest backup, and
// a first built-in cleanup already run on it.
func cleanStore(t *testing.T) (string, *ChunkStore) {
	t.Helper()
	resetChanges()
	t.Cleanup(resetChanges)
	dir, cs := setupGCStore(t)
	snapWithChunk(t, dir, cs, "host/a", "2026-05-01T10:00:00Z", "a-old")
	snapWithChunk(t, dir, cs, "host/a", "2026-05-02T10:00:00Z", "a-new")
	if err := RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 1}); err != nil {
		t.Fatal(err)
	}
	return dir, cs
}

func mustClean(t *testing.T, dir string, want bool, why string) {
	t.Helper()
	if _, got := CleanSince(dir); got != want {
		t.Fatalf("%s: clean = %v, want %v", why, got, want)
	}
}

func cleanup(t *testing.T, dir string, active ActiveSessions) *CleanupReport {
	t.Helper()
	rep, err := RunCleanup(dir, active)
	if err != nil {
		t.Fatalf("RunCleanup: %v (%v)", err, rep.Errors)
	}
	return rep
}

func TestNothingIsCleanBeforeACleanupHasRun(t *testing.T) {
	dir, _ := cleanStore(t)
	mustClean(t, dir, false, "after a restart")
}

// A pass that pruned a backup and swept its chunks has dealt with everything
// it changed itself: the next pass would find nothing.
func TestACleanupThatDidWorkLeavesTheDatastoreClean(t *testing.T) {
	dir, _ := cleanStore(t)
	rep := cleanup(t, dir, nil)
	if rep.SnapshotsRemoved != 1 || rep.GC == nil || rep.GC.ChunksRemoved != 1 {
		t.Fatalf("the pass was meant to prune and sweep: %+v gc %+v", rep, rep.GC)
	}
	mustClean(t, dir, true, "after a pass that pruned and swept")
	cleanup(t, dir, nil)
	mustClean(t, dir, true, "after a second pass with nothing to do")
}

func TestEveryWriterMakesTheNextCleanupRun(t *testing.T) {
	writers := map[string]func(t *testing.T, dir string, cs *ChunkStore){
		"a chunk written": func(t *testing.T, dir string, cs *ChunkStore) { putTestChunk(t, cs, "new chunk") },
		"a chunk replaced": func(t *testing.T, dir string, cs *ChunkStore) {
			d := putTestChunk(t, cs, "replace me")
			cleanup(t, dir, nil) // sweeps it; then put it back by replacement
			if _, ok := CleanSince(dir); !ok {
				t.Fatal("setup: not clean")
			}
			if err := cs.ReplaceChunk(d, []byte("replace me")); err != nil {
				t.Fatal(err)
			}
		},
		"a backup deleted": func(t *testing.T, dir string, cs *ChunkStore) {
			if err := RemoveSnapshot(dir, filepath.Join(dir, "host", "a", "2026-05-02T10:00:00Z")); err != nil {
				t.Fatal(err)
			}
		},
		"a retention changed": func(t *testing.T, dir string, cs *ChunkStore) {
			if err := RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 2}); err != nil {
				t.Fatal(err)
			}
		},
		"a prune from outside the pass": func(t *testing.T, dir string, cs *ChunkStore) {
			snapWithChunk(t, dir, cs, "host/a", "2026-05-03T10:00:00Z", "a-newer")
			cleanup(t, dir, nil)
			snapWithChunk(t, dir, cs, "vm/9", "2026-05-01T10:00:00Z", "v-old")
			snapWithChunk(t, dir, cs, "vm/9", "2026-05-02T10:00:00Z", "v-new")
			cleanup(t, dir, nil)
			if _, ok := CleanSince(dir); !ok {
				t.Fatal("setup: not clean")
			}
			if _, err := RunPruneSafe(dir, "vm", "9", RetentionPolicy{KeepLast: 1}, false, nil); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range writers {
		t.Run(name, func(t *testing.T) {
			dir, cs := cleanStore(t)
			cleanup(t, dir, nil)
			mustClean(t, dir, true, "setup")
			change(t, dir, cs)
			mustClean(t, dir, false, "after "+name)
		})
	}
}

func TestACleanupWithErrorsIsNeverClean(t *testing.T) {
	dir, _ := cleanStore(t)
	// A retention file that cannot be read is reported as an error.
	if err := os.WriteFile(filepath.Join(dir, retentionFile), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	rep, _ := RunCleanup(dir, nil)
	if len(rep.Errors) == 0 {
		t.Fatal("setup: the pass was meant to report an error")
	}
	mustClean(t, dir, false, "after a pass with errors")
}

func TestARetentionForAGroupThatIsGoneIsNotAnError(t *testing.T) {
	dir, _ := cleanStore(t)
	if err := RememberRetention(dir, "host", "gone", RetentionPolicy{KeepLast: 1}); err != nil {
		t.Fatal(err)
	}
	rep := cleanup(t, dir, nil)
	if len(rep.Errors) != 0 {
		t.Fatalf("errors: %v", rep.Errors)
	}
	mustClean(t, dir, true, "with a retention for a missing group")
}

// An unfinished upload folder nobody owns is removed once it is a day old. A
// pass that leaves it because it is younger has not finished the job.
func TestAYoungUnfinishedUploadKeepsTheDatastoreUnclean(t *testing.T) {
	dir, _ := cleanStore(t)
	young := filepath.Join(dir, "host", "a", "2026-05-09T10:00:00Z")
	if err := os.MkdirAll(young, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(young, "part.blob"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	MarkChanged(dir) // the upload that made the folder
	cleanup(t, dir, nil)
	mustClean(t, dir, false, "with an unfinished folder too young to remove")

	real := pruneNow
	pruneNow = func() time.Time { return real().Add(abandonedAfter + time.Hour) }
	defer func() { pruneNow = real }()
	rep, err := RunCleanup(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(young); !os.IsNotExist(serr) {
		t.Fatalf("the day-old unfinished folder was not removed (report %+v)", rep)
	}
	mustClean(t, dir, true, "once the leftover is gone")
}

func TestAnUploadInProgressKeepsOnlyItsOwnDatastoreUnclean(t *testing.T) {
	dir, _ := cleanStore(t)
	// With uploads about, GC keeps chunks written in its last two seconds, so
	// the chunks here are made to look as old as real ones would be.
	backdateAll(t, dir)
	other := t.TempDir()
	elsewhere := &fakeActiveSessions{snapDirs: []string{filepath.Join(other, "host", "b", "2026-05-09T10:00:00Z")}}
	cleanup(t, dir, elsewhere)
	mustClean(t, dir, true, "with an upload to another datastore")

	MarkChanged(dir)
	here := &fakeActiveSessions{floor: time.Now().Add(-time.Minute), haveFloor: true,
		snapDirs: []string{filepath.Join(dir, "host", "a", "2026-05-09T10:00:00Z")}}
	cleanup(t, dir, here)
	mustClean(t, dir, false, "with an upload to this datastore")
}

func TestAChangeDuringTheCleanupIsNotLost(t *testing.T) {
	dir, cs := cleanStore(t)
	afterIndexScan = func() { putTestChunk(t, cs, "written while the pass ran") }
	defer func() { afterIndexScan = nil }()
	cleanup(t, dir, nil)
	mustClean(t, dir, false, "after a pass during which a chunk was written")
}

func TestAJobsCleanupNeverMarksTheDatastoreClean(t *testing.T) {
	dir, _ := cleanStore(t)
	if _, err := RunCleanupWithPolicy(dir, "nightly", []string{"host/a"}, RetentionPolicy{KeepLast: 5}, nil, nil); err != nil {
		t.Fatal(err)
	}
	mustClean(t, dir, false, "after a job's pass")
	cleanup(t, dir, nil)
	mustClean(t, dir, true, "after the built-in pass")
	if _, err := RunCleanupWithPolicy(dir, "nightly", []string{"host/a"}, RetentionPolicy{KeepLast: 5}, nil, nil); err != nil {
		t.Fatal(err)
	}
	mustClean(t, dir, true, "a job that removed nothing leaves the mark alone")
}

func TestACleanMarkExpiresAfterAWeek(t *testing.T) {
	dir, _ := cleanStore(t)
	cleanup(t, dir, nil)
	mustClean(t, dir, true, "setup")
	changeClock = func() time.Time { return time.Now().Add(maxCleanAge + time.Minute) }
	defer func() { changeClock = time.Now }()
	mustClean(t, dir, false, "a week later")
}

func TestTwoSpellingsOfOneDatastoreShareACounter(t *testing.T) {
	dir, _ := cleanStore(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no symbolic links here")
	}
	cleanup(t, dir, nil)
	mustClean(t, link, true, "read through a link")
	MarkChanged(link)
	mustClean(t, dir, false, "after a change made through the link")
}

func backdateAll(t *testing.T, dir string) {
	t.Helper()
	old := time.Now().Add(-time.Hour)
	filepath.WalkDir(filepath.Join(dir, ".chunks"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			os.Chtimes(p, old, old)
		}
		return nil
	})
}

// A chunk on disk that the chunk index has no row for is invisible to the
// sweep of the pass that discovers it. That pass must not be the last word.
func TestACleanupThatFoundAnUnindexedChunkIsNotClean(t *testing.T) {
	dir, cs := cleanStore(t)
	cleanup(t, dir, nil)
	mustClean(t, dir, true, "setup")

	// Written behind the index's back, as when a chunk write succeeds and its
	// index update fails.
	data := []byte("on disk, not in the index")
	d := putTestChunk(t, cs, string(data))
	idx, err := OpenChunkIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.Delete([]string{d}); err != nil {
		t.Fatal(err)
	}
	rep := cleanup(t, dir, nil)
	if rep.IndexRowsAdded == 0 {
		t.Skip("the pass found the chunk without reconciling; nothing to prove")
	}
	mustClean(t, dir, false, "after a pass that only then learned of a chunk")
	cleanup(t, dir, nil)
	if cs.HasChunk(d) {
		t.Fatal("the next pass did not collect the chunk")
	}
	mustClean(t, dir, true, "after the pass that collected it")
}

// A backup an earlier prune could not finish deleting is still an error when
// the only group with a retention has no folder left, and the datastore is
// not clean while it is there.
func TestAnUnfinishedDeleteIsReportedEvenWhenTheGroupIsGone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can delete anything")
	}
	resetChanges()
	t.Cleanup(resetChanges)
	dir, _ := setupGCStore(t)
	if err := RememberRetention(dir, "host", "gone", RetentionPolicy{KeepLast: 1}); err != nil {
		t.Fatal(err)
	}
	stuck := filepath.Join(dir, removingDir, "old-backup-x")
	if err := os.MkdirAll(stuck, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stuck, "part.blob"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stuck, 0o555); err != nil { // its file cannot be unlinked
		t.Fatal(err)
	}
	defer os.Chmod(stuck, 0o755)

	rep, _ := RunCleanup(dir, nil)
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], "old-backup-x") {
		t.Fatalf("errors = %v; the unfinished delete must be reported", rep.Errors)
	}
	mustClean(t, dir, false, "with a delete that cannot finish")
}

// An unused chunk that cannot be looked at is not the same as one that is
// gone. A pass that met one has not finished the job.
func TestAnUnreadableChunkLeavesTheDatastoreUnclean(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read anything")
	}
	dir, cs := cleanStore(t)
	d := putTestChunk(t, cs, "unused, and its folder cannot be read")
	bucket := filepath.Join(dir, ".chunks", d[:4])
	if err := os.Chmod(bucket, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(bucket, 0o700)

	rep, _ := RunCleanup(dir, nil)
	if rep.GC == nil || rep.GC.DeleteFailures == 0 {
		t.Fatalf("the unreadable chunk was not counted: %+v", rep.GC)
	}
	mustClean(t, dir, false, "after a pass that could not read a chunk")
}

// A chunk the index has no row for, in a bucket that cannot be listed, is
// found by nothing. The pass says so rather than calling the datastore clean.
func TestABucketThatCannotBeListedIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read anything")
	}
	dir, cs := cleanStore(t)
	cleanup(t, dir, nil)
	d := putTestChunk(t, cs, "in a bucket nobody can list")
	idx, err := OpenChunkIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.Delete([]string{d}); err != nil {
		t.Fatal(err)
	}
	bucket := filepath.Join(dir, ".chunks", d[:4])
	if err := os.Chmod(bucket, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(bucket, 0o700)

	rep, _ := RunCleanup(dir, nil)
	if len(rep.Errors) == 0 {
		t.Fatal("a bucket that could not be listed went unreported")
	}
	mustClean(t, dir, false, "after a pass that could not list a bucket")
}
