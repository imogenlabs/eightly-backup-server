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
