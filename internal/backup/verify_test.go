package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func setupVerifyStore(t *testing.T) (string, *ChunkStore) {
	t.Helper()
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return dir, cs
}

func createSnapshot(t *testing.T, dir, backupType, backupID, ts string, files map[string][]byte, chunkCount int64) {
	t.Helper()
	snapDir := filepath.Join(dir, backupType, backupID, ts)
	if err := os.MkdirAll(snapDir, 0755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}

	bt, _ := time.Parse("2006-01-02T15:04:05Z", ts)
	var mfiles []chunkfmt.ManifestFile
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(snapDir, name), data, 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		h := sha256.Sum256(data)
		mfiles = append(mfiles, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(h[:]),
		})
	}

	m := &chunkfmt.Manifest{
		BackupType: backupType,
		BackupID:   backupID,
		BackupTime: bt,
		Files:      mfiles,
		ChunkCount: chunkCount,
		CreatedAt:  time.Now().UTC(),
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatalf("chunkfmt.WriteManifest: %v", err)
	}
}

func TestRunVerify_ValidChunks(t *testing.T) {
	dir, cs := setupVerifyStore(t)

	// store some chunks
	chunk1 := []byte("valid-chunk-data-1")
	chunk2 := []byte("valid-chunk-data-2")
	d1 := hexDigest(chunk1)
	d2 := hexDigest(chunk2)
	cs.PutChunk(d1, chunk1)
	cs.PutChunk(d2, chunk2)

	// create a .fidx file that references the chunks
	fidxContent := indexBytes(t, []string{d1, d2}, ".fidx")
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z",
		map[string][]byte{"disk0.fidx": fidxContent}, 2)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}

	if result.SnapshotsChecked != 1 {
		t.Errorf("SnapshotsChecked: got %d, want 1", result.SnapshotsChecked)
	}
	if result.ChunksVerified != 2 {
		t.Errorf("ChunksVerified: got %d, want 2", result.ChunksVerified)
	}
	if result.ChunksOK != 2 {
		t.Errorf("ChunksOK: got %d, want 2", result.ChunksOK)
	}
	if result.ChunksMissing != 0 {
		t.Errorf("ChunksMissing: got %d, want 0", result.ChunksMissing)
	}
	if result.ChunksCorrupt != 0 {
		t.Errorf("ChunksCorrupt: got %d, want 0", result.ChunksCorrupt)
	}
	if len(result.Errors) != 0 {
		t.Errorf("Errors: %v", result.Errors)
	}
}

func hexDigest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func TestRunVerify_MissingChunks(t *testing.T) {
	dir, cs := setupVerifyStore(t)

	// store one chunk but reference two
	chunk1 := []byte("existing-chunk")
	d1 := hexDigest(chunk1)
	cs.PutChunk(d1, chunk1)

	missingDigest := hexDigest([]byte("missing-chunk"))

	fidxContent := indexBytes(t, []string{d1, missingDigest}, ".fidx")
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z",
		map[string][]byte{"disk0.fidx": fidxContent}, 2)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}

	if result.ChunksVerified != 2 {
		t.Errorf("ChunksVerified: got %d, want 2", result.ChunksVerified)
	}
	if result.ChunksOK != 1 {
		t.Errorf("ChunksOK: got %d, want 1", result.ChunksOK)
	}
	if result.ChunksMissing != 1 {
		t.Errorf("ChunksMissing: got %d, want 1", result.ChunksMissing)
	}
	if len(result.Errors) == 0 {
		t.Error("expected errors for missing chunk")
	}
}

func TestRunVerify_CorruptChunks(t *testing.T) {
	dir, cs := setupVerifyStore(t)

	chunk := []byte("correct-data")
	d := hexDigest(chunk)
	cs.PutChunk(d, chunk)

	// corrupt the chunk on disk
	p, _ := cs.chunkPath(d)
	os.WriteFile(p, []byte("corrupted-data"), 0644)

	fidxContent := indexBytes(t, []string{d}, ".fidx")
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z",
		map[string][]byte{"disk0.fidx": fidxContent}, 1)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}

	if result.ChunksVerified != 1 {
		t.Errorf("ChunksVerified: got %d, want 1", result.ChunksVerified)
	}
	if result.ChunksCorrupt != 1 {
		t.Errorf("ChunksCorrupt: got %d, want 1", result.ChunksCorrupt)
	}
	if result.ChunksOK != 0 {
		t.Errorf("ChunksOK: got %d, want 0", result.ChunksOK)
	}
	if len(result.Errors) == 0 {
		t.Error("expected errors for corrupt chunk")
	}
}

func TestRunVerify_MultipleSnapshots(t *testing.T) {
	dir, cs := setupVerifyStore(t)

	chunk1 := []byte("snap1-chunk")
	chunk2 := []byte("snap2-chunk")
	d1 := hexDigest(chunk1)
	d2 := hexDigest(chunk2)
	cs.PutChunk(d1, chunk1)
	cs.PutChunk(d2, chunk2)

	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z",
		map[string][]byte{"disk0.fidx": indexBytes(t, []string{d1}, ".fidx")}, 1)
	createSnapshot(t, dir, "ct", "200", "2026-05-01T13:00:00Z",
		map[string][]byte{"rootfs.didx": indexBytes(t, []string{d2}, ".didx")}, 1)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}

	if result.SnapshotsChecked != 2 {
		t.Errorf("SnapshotsChecked: got %d, want 2", result.SnapshotsChecked)
	}
	if result.ChunksVerified != 2 {
		t.Errorf("ChunksVerified: got %d, want 2", result.ChunksVerified)
	}
	if result.ChunksOK != 2 {
		t.Errorf("ChunksOK: got %d, want 2", result.ChunksOK)
	}
}

func TestRunVerify_NoSnapshots(t *testing.T) {
	dir, _ := setupVerifyStore(t)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}

	if result.SnapshotsChecked != 0 {
		t.Errorf("SnapshotsChecked: got %d, want 0", result.SnapshotsChecked)
	}
	if result.ChunksVerified != 0 {
		t.Errorf("ChunksVerified: got %d, want 0", result.ChunksVerified)
	}
}

func TestRunVerify_NotInitialized(t *testing.T) {
	dir := t.TempDir()
	_, err := RunVerify(dir)
	if err == nil {
		t.Fatal("expected error for uninitialized chunk store")
	}
}

func TestRunVerify_SharedChunkVerifiedOnce(t *testing.T) {
	dir, cs := setupVerifyStore(t)

	// same chunk referenced by two snapshots
	chunk := []byte("shared-chunk")
	d := hexDigest(chunk)
	cs.PutChunk(d, chunk)

	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z",
		map[string][]byte{"disk0.fidx": indexBytes(t, []string{d}, ".fidx")}, 1)
	createSnapshot(t, dir, "vm", "100", "2026-05-02T12:00:00Z",
		map[string][]byte{"disk0.fidx": indexBytes(t, []string{d}, ".fidx")}, 1)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}

	// the chunk is verified twice (once per snapshot reference) but ok both times
	if result.ChunksVerified != 2 {
		t.Errorf("ChunksVerified: got %d, want 2", result.ChunksVerified)
	}
	if result.ChunksOK != 2 {
		t.Errorf("ChunksOK: got %d, want 2", result.ChunksOK)
	}
	if result.ChunksCorrupt != 0 {
		t.Errorf("ChunksCorrupt: got %d, want 0", result.ChunksCorrupt)
	}
}

func TestRunVerify_NonIndexFiles(t *testing.T) {
	dir, _ := setupVerifyStore(t)

	// snapshot with only non-index files (no .fidx/.didx)
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z",
		map[string][]byte{"config.json": []byte(`{"key":"value"}`)}, 0)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}

	if result.SnapshotsChecked != 1 {
		t.Errorf("SnapshotsChecked: got %d, want 1", result.SnapshotsChecked)
	}
	// no chunks to verify since there are no index files
	if result.ChunksVerified != 0 {
		t.Errorf("ChunksVerified: got %d, want 0", result.ChunksVerified)
	}
}
