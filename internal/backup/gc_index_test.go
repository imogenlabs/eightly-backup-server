package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// indexBytes builds a real binary .fidx (default) or .didx from hex digests —
// the format production actually writes (the old tests used a text format that
// no real index ever has).
func indexBytes(t *testing.T, hexDigests []string, ext string) []byte {
	t.Helper()
	var raws [][32]byte
	for _, h := range hexDigests {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad digest %q: %v", h, err)
		}
		var d [32]byte
		copy(d[:], b)
		raws = append(raws, d)
	}
	var buf bytes.Buffer
	if ext == ".didx" {
		var entries []chunkfmt.DynamicEntry
		var off uint64
		for _, d := range raws {
			off += 1024
			entries = append(entries, chunkfmt.DynamicEntry{EndOffset: off, Digest: d})
		}
		if err := chunkfmt.WriteDynamicIndex(&buf, entries); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := WriteFixedIndex(&buf, uint64(len(raws))*1024, 1024, raws); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// writeChunk stores a plaintext chunk and returns its hex digest + raw [32]byte.
func writeChunk(t *testing.T, cs *ChunkStore, data []byte) (string, [32]byte) {
	t.Helper()
	d := sha256.Sum256(data)
	if _, err := cs.PutChunk(hex.EncodeToString(d[:]), data); err != nil {
		t.Fatalf("put chunk: %v", err)
	}
	return hex.EncodeToString(d[:]), d
}

// writeSnapshotIndex writes a vm/100/<ts> snapshot whose .fidx references digs.
func writeSnapshotIndex(t *testing.T, datastore string, digs [][32]byte) {
	t.Helper()
	snapDir := filepath.Join(datastore, "vm", "100", "2026-06-05T12:00:00Z")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var fidx bytes.Buffer
	if err := WriteFixedIndex(&fidx, uint64(len(digs))*1024, 1024, digs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "disk.img.fidx"), fidx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestIndexedGCSweepsOnlyUnreferenced(t *testing.T) {
	ds := t.TempDir()
	cs := NewChunkStore(ds)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}

	aHex, aRaw := writeChunk(t, cs, []byte("chunk A — referenced"))
	bHex, bRaw := writeChunk(t, cs, []byte("chunk B — referenced"))
	cHex, _ := writeChunk(t, cs, []byte("chunk C — orphan, should be swept"))

	// Snapshot references A and B only; C is garbage.
	writeSnapshotIndex(t, ds, [][32]byte{aRaw, bRaw})

	res, err := RunGC(ds)
	if err != nil {
		t.Fatal(err)
	}
	if res.ChunksReferenced != 2 || res.ChunksRemoved != 1 {
		t.Fatalf("want 2 referenced / 1 removed, got %+v", res)
	}
	if !cs.HasChunk(aHex) || !cs.HasChunk(bHex) {
		t.Error("referenced chunks must survive GC")
	}
	if cs.HasChunk(cHex) {
		t.Error("orphan chunk C should have been swept")
	}

	// Idempotent: a second GC removes nothing.
	res2, err := RunGC(ds)
	if err != nil {
		t.Fatal(err)
	}
	if res2.ChunksRemoved != 0 {
		t.Fatalf("second GC should remove nothing, got %+v", res2)
	}
	if idx, _ := OpenChunkIndex(ds); idx != nil {
		idx.Close()
	}
}

// TestIndexedGCMigratesLegacyDatastore proves a datastore whose chunks predate
// the index (no DB) is migrated from disk on first GC, then swept correctly —
// and that liveness never depended on atime.
func TestIndexedGCMigratesLegacyDatastore(t *testing.T) {
	ds := t.TempDir()
	cs := NewChunkStore(ds)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	_, aRaw := writeChunk(t, cs, []byte("legacy referenced chunk"))
	orphanHex, _ := writeChunk(t, cs, []byte("legacy orphan chunk"))
	writeSnapshotIndex(t, ds, [][32]byte{aRaw})

	// Simulate a pre-index datastore: drop the DB the writes just created.
	if idx, _ := OpenChunkIndex(ds); idx != nil {
		idx.Close()
	}
	os.Remove(ChunkIndexPath(ds))

	res, err := RunGC(ds)
	if err != nil {
		t.Fatal(err)
	}
	if res.ChunksRemoved != 1 {
		t.Fatalf("migration GC should sweep the 1 orphan, got %+v", res)
	}
	if cs.HasChunk(orphanHex) {
		t.Error("orphan should be swept after migration")
	}
	if idx, _ := OpenChunkIndex(ds); idx != nil {
		idx.Close()
	}
}

func TestChunkIndexRebuildAndDelete(t *testing.T) {
	ds := t.TempDir()
	idx, err := OpenChunkIndex(ds)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()

	for _, d := range []string{"aa", "bb", "cc"} {
		full := d + "00000000000000000000000000000000000000000000000000000000000000"[:62]
		if err := idx.AddChunk(full, 100); err != nil {
			t.Fatal(err)
		}
	}
	n, _ := idx.Count()
	if n != 3 {
		t.Fatalf("want 3 chunks, got %d", n)
	}

	ref := map[string]struct{}{
		"aa" + "00000000000000000000000000000000000000000000000000000000000000"[:62]: {},
	}
	if err := idx.Rebuild(ref); err != nil {
		t.Fatal(err)
	}
	zero, err := idx.ZeroRefDigests()
	if err != nil {
		t.Fatal(err)
	}
	if len(zero) != 2 {
		t.Fatalf("want 2 unreferenced, got %d (%v)", len(zero), zero)
	}
	if err := idx.Delete(zero); err != nil {
		t.Fatal(err)
	}
	n, _ = idx.Count()
	if n != 1 {
		t.Fatalf("after delete want 1 chunk, got %d", n)
	}
}
