package backup

import (
	"os"
	"path/filepath"
	"testing"
)

// A chunk that reached the disk but whose index registration failed has no row,
// so status read it as missing.
func TestReconcileRecordsAChunkWithNoIndexRow(t *testing.T) {
	dir, cs := setupGCStore(t)
	kept := putTestChunk(t, cs, "registered")
	lost := putTestChunk(t, cs, "registration-failed")
	idx, err := OpenChunkIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.Delete([]string{lost}); err != nil {
		t.Fatal(err)
	}
	if n, _ := idx.Count(); n != 1 {
		t.Fatalf("setup: index holds %d rows, want 1", n)
	}

	added, err := ReconcileChunkIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	if added != 1 {
		t.Errorf("added %d rows, want 1", added)
	}
	count, bytes, unsized, err := idx.Stats()
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(filepath.Join(dir, ".chunks", lost[:4], lost))
	if count != 2 || unsized != 0 || bytes < info.Size() {
		t.Errorf("after reconcile: count=%d bytes=%d unsized=%d", count, bytes, unsized)
	}

	again, err := ReconcileChunkIndex(dir)
	if err != nil || again != 0 {
		t.Errorf("second pass added %d (err %v), want 0", again, err)
	}
	_ = kept
}

func TestCleanupReconcilesTheIndexAndSaysSo(t *testing.T) {
	dir, cs := setupGCStore(t)
	// Unreferenced and unregistered: collection cannot see it, only the directory
	// walk can.
	snapWithChunk(t, dir, cs, "host/a", "2026-05-03T10:00:00Z", "registered") // keeps the index non-empty
	d := putTestChunk(t, cs, "unregistered")
	idx, _ := OpenChunkIndex(dir)
	idx.Delete([]string{d})

	rep, err := RunCleanup(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.IndexRowsAdded != 1 {
		t.Errorf("report says %d rows added, want 1", rep.IndexRowsAdded)
	}
	if n, _ := idx.Count(); n != 2 {
		t.Errorf("index holds %d rows after cleanup, want 2", n)
	}
}
