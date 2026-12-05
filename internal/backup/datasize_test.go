package backup

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func writeDidx(t *testing.T, path string, ends ...uint64) {
	t.Helper()
	var entries []chunkfmt.DynamicEntry
	for _, e := range ends {
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: e})
	}
	var buf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&buf, entries); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeFidx(t *testing.T, path string, size uint64) {
	t.Helper()
	chunk := uint64(4 << 20)
	digests := make([][32]byte, (size+chunk-1)/chunk)
	var buf bytes.Buffer
	if err := WriteFixedIndex(&buf, size, chunk, digests); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func finish(t *testing.T, snap string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(snap, "index.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The size of a backup is the data its indexes describe. Before this, every
// size and the dedup ratio used the bytes of the index files: a 106 MB agent
// backup counted as 44 KB and the datastore showed a 0.00x ratio.
func TestSnapshotDataSizeReadsTheIndexes(t *testing.T) {
	snap := filepath.Join(t.TempDir(), "host", "imac", "2026-12-01T21:09:57Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	writeDidx(t, filepath.Join(snap, "src__big.bin.didx"), 4<<20, 9<<20, 52428800)
	writeDidx(t, filepath.Join(snap, "src__docs__empty.txt.didx")) // an empty file: no entries
	writeFidx(t, filepath.Join(snap, "drive-scsi0.fidx"), 32<<30)
	// The bare 40-byte entries an Eight.ly OS box uploads, with no header.
	var bare bytes.Buffer
	for _, e := range []uint64{1000, 123456} {
		var entry [40]byte
		binary.LittleEndian.PutUint64(entry[:8], e)
		bare.Write(entry[:])
	}
	if err := os.WriteFile(filepath.Join(snap, "root.files.didx"), bare.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	// Neither layout: counts as nothing rather than as garbage.
	if err := os.WriteFile(filepath.Join(snap, "broken.didx"), []byte("not an index"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := SnapshotDataSize(snap); got != 0 {
		t.Fatalf("a snapshot with no index.json is still uploading: got %d, want 0", got)
	}
	finish(t, snap)
	want := int64(52428800 + 0 + 32<<30 + 123456)
	if got := SnapshotDataSize(snap); got != want {
		t.Fatalf("SnapshotDataSize = %d, want %d", got, want)
	}
}

func TestSnapshotDataSizeIsCachedUntilTheSnapshotChanges(t *testing.T) {
	snap := filepath.Join(t.TempDir(), "vm", "100", "2026-12-01T00:00:00Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFidx(t, filepath.Join(snap, "disk.fidx"), 8<<20)
	finish(t, snap)
	if got := SnapshotDataSize(snap); got != 8<<20 {
		t.Fatalf("first read = %d, want %d", got, 8<<20)
	}

	// Rewritten in place with the same index.json time: the cached answer stands.
	writeFidx(t, filepath.Join(snap, "disk.fidx"), 16<<20)
	if got := SnapshotDataSize(snap); got != 8<<20 {
		t.Fatalf("cached read = %d, want %d", got, 8<<20)
	}

	// A new index.json is a changed snapshot: read again.
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(filepath.Join(snap, "index.json"), later, later); err != nil {
		t.Fatal(err)
	}
	if got := SnapshotDataSize(snap); got != 16<<20 {
		t.Fatalf("read after index.json changed = %d, want %d", got, 16<<20)
	}
}

// Sizes come from uploaded indexes, so two absurd ones must not wrap the total
// negative.
func TestSnapshotDataSizeDoesNotOverflow(t *testing.T) {
	snap := filepath.Join(t.TempDir(), "vm", "100", "2026-12-01T00:00:00Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	writeDidx(t, filepath.Join(snap, "a.didx"), 1<<63)
	writeDidx(t, filepath.Join(snap, "b.didx"), 1<<63)
	writeDidx(t, filepath.Join(snap, "c.didx"), 1<<62)
	finish(t, snap)
	if got := SnapshotDataSize(snap); got != maxSize {
		t.Fatalf("SnapshotDataSize = %d, want the cap %d", got, int64(maxSize))
	}
	if got := AddSizes(maxSize, maxSize); got != maxSize {
		t.Fatalf("AddSizes = %d, want %d", got, int64(maxSize))
	}
}

// A read that fails is not remembered: once the index can be read, the real
// size is reported, not the short total from the failed read.
func TestSnapshotDataSizeDoesNotCacheAFailedRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a file with no permissions")
	}
	snap := filepath.Join(t.TempDir(), "host", "srv", "2026-12-01T00:00:00Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	idx := filepath.Join(snap, "big.didx")
	writeDidx(t, idx, 5000)
	finish(t, snap)
	if err := os.Chmod(idx, 0); err != nil {
		t.Fatal(err)
	}
	if got := SnapshotDataSize(snap); got != 0 {
		t.Fatalf("unreadable index: got %d, want 0", got)
	}
	if err := os.Chmod(idx, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := SnapshotDataSize(snap); got != 5000 {
		t.Fatalf("after the index became readable: got %d, want 5000", got)
	}
}

// Backups removed by retention are dropped from the cache.
func TestForgetSnapshotSizesDropsDeletedBackups(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "vm", "100", "a")
	gone := filepath.Join(root, "vm", "100", "b")
	other := filepath.Join(t.TempDir(), "vm", "100", "c") // another datastore
	for _, snap := range []string{keep, gone, other} {
		if err := os.MkdirAll(snap, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFidx(t, filepath.Join(snap, "disk.fidx"), 4<<20)
		finish(t, snap)
		SnapshotDataSize(snap)
	}
	ForgetSnapshotSizes(root, map[string]bool{keep: true})
	for snap, want := range map[string]bool{keep: true, gone: false, other: true} {
		if _, ok := dataSizeCache.Load(snap); ok != want {
			t.Errorf("%s cached = %v, want %v", snap, ok, want)
		}
	}
}
