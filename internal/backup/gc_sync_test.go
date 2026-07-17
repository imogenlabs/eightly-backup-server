package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// EBS-145. Claim under test: a sync in progress writes chunks into the shared
// store before publishing its snapshot, so a concurrent GC could sweep them
// (the EBS-107 class, in a sibling path).
//
// It cannot, and this test pins why. syncengine's pullSnapshot writes the
// index files into its .synctmp-* staging dir FIRST and only then pulls chunks.
// collectReferencedDigests walks the whole datastore and skips only .chunks, so
// it parses the index sitting inside .synctmp-* and marks those chunks
// referenced for the entire pull window.
//
// This is load-bearing and easy to break two ways: by skipping dot-dirs in the
// GC walk, or by reordering pullSnapshot to fetch chunks before writing the
// index. Either would turn this RED.
func TestGC_KeepsChunksReferencedByInFlightSyncTmpDir(t *testing.T) {
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}

	// A chunk a sync has just pulled but has not published yet.
	dig, raw := writeChunk(t, cs, []byte("chunk pulled by an in-flight sync"))

	// Mimic pullSnapshot mid-run: a .synctmp-* staging dir holding the index
	// that references the chunk, with no manifest yet and no final rename.
	groupDir := filepath.Join(dir, "vm", "100")
	if err := os.MkdirAll(groupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tmpDir, err := os.MkdirTemp(groupDir, ".synctmp-")
	if err != nil {
		t.Fatal(err)
	}
	var fidx bytes.Buffer
	if err := WriteFixedIndex(&fidx, 1024, 1024, [][32]byte{raw}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "disk.img.fidx"), fidx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := RunGC(dir)
	if err != nil {
		t.Fatalf("gc: %v", err)
	}
	if !cs.HasChunk(dig) {
		t.Fatalf("GC deleted a chunk referenced by an in-flight sync's staging index (removed=%d)", res.ChunksRemoved)
	}
	if res.ChunksRemoved != 0 {
		t.Fatalf("expected 0 chunks removed, got %d", res.ChunksRemoved)
	}
}

// Control: the protection above must come from the index reference, not from
// GC simply ignoring anything under a dot-dir. An orphan with no index anywhere
// must still be collected.
func TestGC_StillCollectsOrphanAlongsideSyncTmpDir(t *testing.T) {
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}

	_, raw := writeChunk(t, cs, []byte("referenced"))
	orphan, _ := writeChunk(t, cs, []byte("orphan nobody references"))

	groupDir := filepath.Join(dir, "vm", "100")
	if err := os.MkdirAll(groupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tmpDir, err := os.MkdirTemp(groupDir, ".synctmp-")
	if err != nil {
		t.Fatal(err)
	}
	var fidx bytes.Buffer
	if err := WriteFixedIndex(&fidx, 1024, 1024, [][32]byte{raw}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "disk.img.fidx"), fidx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := RunGC(dir); err != nil {
		t.Fatalf("gc: %v", err)
	}
	if cs.HasChunk(orphan) {
		t.Fatal("GC failed to collect a true orphan — the sync-tmp protection is over-broad")
	}
}
