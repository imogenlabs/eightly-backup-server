package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupGCStore(t *testing.T) (string, *ChunkStore) {
	t.Helper()
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return dir, cs
}

func putTestChunk(t *testing.T, cs *ChunkStore, content string) string {
	t.Helper()
	data := []byte(content)
	h := sha256.Sum256(data)
	d := hex.EncodeToString(h[:])
	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk(%s): %v", content, err)
	}
	return d
}

func writeIndexFile(t *testing.T, dir, name string, digests []string) {
	t.Helper()
	ext := ".fidx"
	if strings.HasSuffix(name, ".didx") {
		ext = ".didx"
	}
	data := indexBytes(t, digests, ext)
	full := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(full, data, 0644); err != nil {
		t.Fatalf("write index: %v", err)
	}
}

func TestRunGC_NoOrphans(t *testing.T) {
	dir, cs := setupGCStore(t)

	d1 := putTestChunk(t, cs, "referenced-chunk-1")
	d2 := putTestChunk(t, cs, "referenced-chunk-2")

	// create a .fidx file that references both chunks
	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{d1, d2})

	result, err := RunGC(dir)
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}

	if result.ChunksRemoved != 0 {
		t.Errorf("expected 0 removed, got %d", result.ChunksRemoved)
	}
	if result.ChunksTotal != 2 {
		t.Errorf("expected 2 total, got %d", result.ChunksTotal)
	}
	if result.ChunksReferenced != 2 {
		t.Errorf("expected 2 referenced, got %d", result.ChunksReferenced)
	}

	// both chunks should still exist
	if !cs.HasChunk(d1) {
		t.Error("referenced chunk d1 was removed")
	}
	if !cs.HasChunk(d2) {
		t.Error("referenced chunk d2 was removed")
	}
}

func TestRunGC_RemovesOrphans(t *testing.T) {
	dir, cs := setupGCStore(t)

	referenced := putTestChunk(t, cs, "keep-this")
	orphan := putTestChunk(t, cs, "remove-this")

	// only reference one chunk
	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{referenced})

	result, err := RunGC(dir)
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}

	if result.ChunksRemoved != 1 {
		t.Errorf("expected 1 removed, got %d", result.ChunksRemoved)
	}
	if result.BytesFreed <= 0 {
		t.Error("BytesFreed should be positive")
	}
	if result.BytesFreedHuman == "" {
		t.Error("BytesFreedHuman should not be empty")
	}

	if !cs.HasChunk(referenced) {
		t.Error("referenced chunk was removed")
	}
	if cs.HasChunk(orphan) {
		t.Error("orphan chunk was not removed")
	}
}

func TestRunGC_KeepsAllReferenced(t *testing.T) {
	dir, cs := setupGCStore(t)

	d1 := putTestChunk(t, cs, "chunk-a")
	d2 := putTestChunk(t, cs, "chunk-b")
	d3 := putTestChunk(t, cs, "chunk-c")

	// reference all chunks across two index files
	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{d1, d2})
	writeIndexFile(t, dir, "ct/200/2026-05-01T12:00:00Z/rootfs.didx", []string{d3})

	result, err := RunGC(dir)
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}

	if result.ChunksRemoved != 0 {
		t.Errorf("expected 0 removed, got %d", result.ChunksRemoved)
	}
	if result.ChunksReferenced != 3 {
		t.Errorf("expected 3 referenced, got %d", result.ChunksReferenced)
	}
}

func TestRunGC_EmptyStore(t *testing.T) {
	dir, _ := setupGCStore(t)

	result, err := RunGC(dir)
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}

	if result.ChunksTotal != 0 {
		t.Errorf("expected 0 total, got %d", result.ChunksTotal)
	}
	if result.ChunksRemoved != 0 {
		t.Errorf("expected 0 removed, got %d", result.ChunksRemoved)
	}
}

func TestRunGC_NotInitialized(t *testing.T) {
	dir := t.TempDir()
	_, err := RunGC(dir)
	if err == nil {
		t.Fatal("expected error for uninitialized chunk store")
	}
}

func TestRunGC_DiDXReference(t *testing.T) {
	dir, cs := setupGCStore(t)

	referenced := putTestChunk(t, cs, "didx-referenced")
	orphan := putTestChunk(t, cs, "didx-orphan")

	// use .didx instead of .fidx
	writeIndexFile(t, dir, "host/node1/2026-05-01T12:00:00Z/volumes.didx", []string{referenced})

	result, err := RunGC(dir)
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}

	if result.ChunksRemoved != 1 {
		t.Errorf("expected 1 removed, got %d", result.ChunksRemoved)
	}
	if cs.HasChunk(orphan) {
		t.Error("orphan should have been removed")
	}
	if !cs.HasChunk(referenced) {
		t.Error("referenced chunk was incorrectly removed")
	}
}

func TestRunGC_SingleReferencedChunkKept(t *testing.T) {
	dir, cs := setupGCStore(t)

	d := putTestChunk(t, cs, "single-referenced")

	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{d})

	result, err := RunGC(dir)
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}

	if result.ChunksRemoved != 0 {
		t.Errorf("expected 0 removed, got %d", result.ChunksRemoved)
	}
	if !cs.HasChunk(d) {
		t.Error("referenced chunk was removed")
	}
}
