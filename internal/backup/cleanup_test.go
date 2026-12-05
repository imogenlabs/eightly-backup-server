package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRememberedRetentionRoundTripsAndClears(t *testing.T) {
	dir := t.TempDir()
	if err := RememberRetention(dir, "vm", "100", RetentionPolicy{KeepDaily: 3}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadRetentions(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got["vm/100"].KeepDaily != 3 {
		t.Fatalf("got %+v", got)
	}
	// A box that drops its retention must stop being pruned on its behalf.
	if err := RememberRetention(dir, "vm", "100", RetentionPolicy{}); err != nil {
		t.Fatal(err)
	}
	got, _ = LoadRetentions(dir)
	if _, ok := got["vm/100"]; ok {
		t.Fatalf("an all-zero policy was kept: %+v", got)
	}
}

func snapWithChunk(t *testing.T, dir string, cs *ChunkStore, group, ts, content string) string {
	t.Helper()
	d := putTestChunk(t, cs, content)
	writeIndexFile(t, dir, group+"/"+ts+"/disk.didx", []string{d})
	if err := os.WriteFile(filepath.Join(dir, group, ts, "index.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCleanupPrunesByEachGroupsOwnRetentionThenCollects(t *testing.T) {
	dir, cs := setupGCStore(t)
	old1 := snapWithChunk(t, dir, cs, "host/a", "2026-05-01T10:00:00Z", "a-old-1")
	old2 := snapWithChunk(t, dir, cs, "host/a", "2026-05-02T10:00:00Z", "a-old-2")
	newest := snapWithChunk(t, dir, cs, "host/a", "2026-05-03T10:00:00Z", "a-new")
	// Group b never sent a retention: nothing in it may be deleted.
	b1 := snapWithChunk(t, dir, cs, "host/b", "2026-05-01T10:00:00Z", "b-1")
	snapWithChunk(t, dir, cs, "host/b", "2026-05-02T10:00:00Z", "b-2")
	orphan := putTestChunk(t, cs, "left-by-a-failed-upload")
	// Fresh chunk files sit inside GC's in-flight window only when a session is
	// active; none is here, so the orphan is fair game.

	if err := RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 1}); err != nil {
		t.Fatal(err)
	}

	rep, err := RunCleanup(dir, nil)
	if err != nil {
		t.Fatalf("RunCleanup: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "host/a/2026-05-01T10:00:00Z")); err == nil {
		t.Error("expired snapshot of group a was kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "host/a/2026-05-03T10:00:00Z")); err != nil {
		t.Error("the newest snapshot of group a was removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "host/b/2026-05-01T10:00:00Z")); err != nil {
		t.Error("group b has no retention and lost a snapshot")
	}
	if cs.HasChunk(old1) || cs.HasChunk(old2) || cs.HasChunk(orphan) {
		t.Error("an unreferenced chunk survived the collection")
	}
	if !cs.HasChunk(newest) || !cs.HasChunk(b1) {
		t.Error("a chunk a remaining index references was swept")
	}
	if rep.SnapshotsRemoved != 2 || rep.GC == nil || rep.GC.ChunksRemoved != 3 || rep.GC.BytesFreed == 0 {
		t.Errorf("report does not say what was freed: %+v gc=%+v", rep, rep.GC)
	}

	st, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastGCTime == nil || time.Since(*st.LastGCTime) > time.Minute {
		t.Errorf("last GC time not recorded: %+v", st)
	}
	if st.LastCleanup == nil || st.LastCleanup.SnapshotsRemoved != 2 {
		t.Errorf("last cleanup not recorded: %+v", st.LastCleanup)
	}
}

func TestCleanupStillCollectsWhenADeleteIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can delete anything")
	}
	dir, cs := setupGCStore(t)
	snapWithChunk(t, dir, cs, "host/a", "2026-05-01T10:00:00Z", "refused")
	snapWithChunk(t, dir, cs, "host/a", "2026-05-02T10:00:00Z", "kept")
	orphan := putTestChunk(t, cs, "orphan")
	RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 1})
	group := filepath.Join(dir, "host/a")
	os.Chmod(group, 0o555)
	t.Cleanup(func() { os.Chmod(group, 0o755) })

	rep, err := RunCleanup(dir, nil)
	if err != nil {
		t.Fatalf("RunCleanup: %v", err)
	}
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], "2026-05-01T10:00:00Z") || !strings.Contains(rep.Errors[0], "permission denied") {
		t.Errorf("refused delete not reported by name and reason: %v", rep.Errors)
	}
	if cs.HasChunk(orphan) {
		t.Error("a refused delete stopped garbage collection, which is the deadlock this ticket removes")
	}
}

// Legacy chunks enter the index with size 0; if nothing ever fills the size in,
// the status page walks the whole store forever (Codex, PR 114).
func TestGCBackfillsTheSizesOfLegacyChunks(t *testing.T) {
	dir, cs := setupGCStore(t)
	d := putTestChunk(t, cs, "legacy-chunk")
	writeIndexFile(t, dir, "host/a/2026-05-01T10:00:00Z/disk.didx", []string{d})
	idx, err := OpenChunkIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	// What an index seeded by Populate looks like: the row exists, size 0.
	if err := idx.Populate([]string{d}); err != nil {
		t.Fatal(err)
	}
	if _, err := idx.db.Exec(`UPDATE chunks SET size=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGC(dir); err != nil {
		t.Fatal(err)
	}
	count, bytes, unsized, err := idx.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || unsized != 0 || bytes == 0 {
		t.Errorf("count=%d bytes=%d unsized=%d; every row should carry its size", count, bytes, unsized)
	}
}

// A scheduled prune-and-GC job applies its own retention to every group and is
// recorded as the last cleanup. It used to run its own loop: it pruned and
// collected, but the datastore page went on showing the older built-in pass.
func TestCleanupWithAJobsPolicyIsRecorded(t *testing.T) {
	dir, cs := setupGCStore(t)
	old := snapWithChunk(t, dir, cs, "host/a", "2026-05-01T10:00:00Z", "a-old")
	snapWithChunk(t, dir, cs, "host/a", "2026-05-02T10:00:00Z", "a-new")
	snapWithChunk(t, dir, cs, "host/b", "2026-05-01T10:00:00Z", "b-old")
	snapWithChunk(t, dir, cs, "host/b", "2026-05-02T10:00:00Z", "b-new")

	var stages int
	rep, err := RunCleanupWithPolicy(dir, "hourly-prune", []string{"host/a", "host/b"}, RetentionPolicy{KeepLast: 1}, nil,
		func(int, int, string) { stages++ })
	if err != nil {
		t.Fatal(err)
	}
	if rep.SnapshotsRemoved != 2 || rep.GroupsPruned != 2 || cs.HasChunk(old) {
		t.Fatalf("the job's retention was not applied to both groups: %+v", rep)
	}
	if stages == 0 {
		t.Error("collection progress was not reported to the job's task")
	}
	st, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastCleanup == nil || st.LastCleanup.SnapshotsRemoved != 2 || st.LastCleanup.GC == nil {
		t.Fatalf("the job was not recorded as the last cleanup: %+v", st.LastCleanup)
	}
}

// A scheduled job's pass is shown as the last cleanup but does not move the
// built-in pass's clock: an hourly job must not keep each group's remembered
// retention from ever being applied.
func TestAJobsCleanupDoesNotMoveTheBuiltinClock(t *testing.T) {
	dir, cs := setupGCStore(t)
	snapWithChunk(t, dir, cs, "host/a", "2026-05-01T10:00:00Z", "a")
	if _, err := RunCleanupWithPolicy(dir, "hourly-prune", []string{"host/a"}, RetentionPolicy{KeepLast: 5}, nil, nil); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastCleanup == nil || st.LastCleanup.Job != "hourly-prune" || st.LastBuiltinCleanup != nil {
		t.Fatalf("job pass: last=%+v builtin=%v", st.LastCleanup, st.LastBuiltinCleanup)
	}
	if _, err := RunCleanup(dir, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = LoadState(dir); st.LastBuiltinCleanup == nil || st.LastCleanup.Job != "" {
		t.Fatalf("built-in pass not recorded: last=%+v builtin=%v", st.LastCleanup, st.LastBuiltinCleanup)
	}
}

// Prune removes a backup in one rename out of the backup tree, so verify never
// sees it half-deleted (index.json gone, old indexes still there). What a crash
// leaves in the removal folder is not read by GC and is cleared by the next
// prune.
func TestPruneRemovesBackupsAtOnceAndGCIgnoresTheRemovalFolder(t *testing.T) {
	dir, cs := setupGCStore(t)
	old := snapWithChunk(t, dir, cs, "host/a", "2026-05-01T10:00:00Z", "a-old")
	snapWithChunk(t, dir, cs, "host/a", "2026-05-02T10:00:00Z", "a-new")

	res, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	if err != nil || res.Removed != 1 {
		t.Fatalf("prune: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "host/a/2026-05-01T10:00:00Z")); !os.IsNotExist(err) {
		t.Fatal("the pruned backup is still in the backup tree")
	}
	if left, _ := os.ReadDir(filepath.Join(dir, removingDir)); len(left) != 0 {
		t.Fatalf("the removal folder still holds %d entries", len(left))
	}

	// A crash left a half-deleted backup in the removal folder, with an index
	// that cannot be read. GC must neither keep its chunk nor abort on it.
	stale := filepath.Join(dir, removingDir, "2026-05-01T10:00:00Z-crashed")
	writeIndexFile(t, dir, removingDir+"/2026-05-01T10:00:00Z-crashed/disk.didx", []string{old})
	if err := os.WriteFile(filepath.Join(stale, "broken.fidx"), []byte("not an index"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGCSafe(dir, nil, nil); err != nil {
		t.Fatalf("GC read the removal folder: %v", err)
	}
	if cs.HasChunk(old) {
		t.Error("a chunk referenced only by a backup being deleted was kept")
	}
	if _, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("prune did not clear what a crash left in the removal folder")
	}
}

// A delete that cannot finish is reported, not shown as success: the space is
// still in use.
func TestPruneReportsADeleteThatCannotFinish(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can delete anything")
	}
	dir, cs := setupGCStore(t)
	snapWithChunk(t, dir, cs, "host/a", "2026-05-02T10:00:00Z", "a-new")
	stuck := filepath.Join(dir, removingDir, "old-backup-x")
	if err := os.MkdirAll(stuck, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stuck, "disk.didx"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stuck, 0o555); err != nil { // its file cannot be unlinked
		t.Fatal(err)
	}
	defer os.Chmod(stuck, 0o755)

	res, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	if err == nil || !strings.Contains(err.Error(), removingDir+"/old-backup-x") {
		t.Fatalf("err = %v; the unfinished delete must fail the prune and name the folder", err)
	}
	if res == nil || len(res.Errors) != 1 || res.Errors[0].Snapshot != removingDir+"/old-backup-x" {
		t.Fatalf("result = %+v; the unfinished delete must be listed", res)
	}
}

// A removal folder that cannot be read may hold leftovers: that is reported.
func TestPruneReportsAnUnreadableRemovalFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read anything")
	}
	dir, cs := setupGCStore(t)
	snapWithChunk(t, dir, cs, "host/a", "2026-05-02T10:00:00Z", "a-new")
	trash := filepath.Join(dir, removingDir)
	if err := os.MkdirAll(trash, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(trash, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(trash, 0o755)
	res, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	if err == nil || res == nil || len(res.Errors) != 1 || res.Errors[0].Snapshot != removingDir {
		t.Fatalf("res=%+v err=%v; an unreadable removal folder must be reported", res, err)
	}
}
