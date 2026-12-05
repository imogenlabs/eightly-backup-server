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

// Verify runs alongside prune instead of holding up the cloud copy
// for hours. A backup pruned between verify listing it and reading it, and an
// upload still in progress, are skipped, not reported as damage: on 1 Dec a
// verify during a prune reported "7 errors" for backups being removed.
func TestRunVerifySkipsBackupsPrunedOrStillUploading(t *testing.T) {
	dir, cs := setupVerifyStore(t)
	chunk := []byte("a-chunk")
	d := hexDigest(chunk)
	cs.PutChunk(d, chunk)
	idx := indexBytes(t, []string{d}, ".fidx")
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z", map[string][]byte{"disk0.fidx": idx}, 1)
	createSnapshot(t, dir, "vm", "100", "2026-05-02T12:00:00Z", map[string][]byte{"disk0.fidx": idx}, 1)
	// An upload in progress: files, but no index.json yet.
	uploading := filepath.Join(dir, "vm", "100", "2026-05-03T12:00:00Z")
	if err := os.MkdirAll(uploading, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploading, "disk0.fidx.tmp"), []byte("partial"), 0o644); err != nil {
		t.Fatal(err)
	}

	pruned := filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
	beforeSnapshotVerify = func(snap string) {
		if snap == pruned {
			os.RemoveAll(snap) // a prune removing it right now
		}
	}
	defer func() { beforeSnapshotVerify = nil }()

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if result.SnapshotsChecked != 1 || result.SnapshotsSkipped != 2 || len(result.Errors) != 0 {
		t.Fatalf("checked=%d skipped=%d errors=%v; want 1, 2, none", result.SnapshotsChecked, result.SnapshotsSkipped, result.Errors)
	}
}

// Only a missing manifest means "uploading or pruned". A backup that exists but
// cannot be read is reported as an error, never quietly skipped.
func TestRunVerifyReportsAnUnreadableBackup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a folder with no permissions")
	}
	dir, cs := setupVerifyStore(t)
	chunk := []byte("a-chunk")
	d := hexDigest(chunk)
	cs.PutChunk(d, chunk)
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z", map[string][]byte{"disk0.fidx": indexBytes(t, []string{d}, ".fidx")}, 1)
	snap := filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
	if err := os.Chmod(snap, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(snap, 0o755)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if result.SnapshotsSkipped != 0 || len(result.Errors) == 0 {
		t.Fatalf("skipped=%d errors=%v; an unreadable backup must be an error", result.SnapshotsSkipped, result.Errors)
	}
}

// A finished backup that lost its index.json cannot be restored and must be
// reported; only a folder touched within an upload's time is skipped.
func TestRunVerifyReportsAnOldBackupWithNoManifest(t *testing.T) {
	dir, _ := setupVerifyStore(t)
	old := filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(old, "disk0.fidx")
	if err := os.WriteFile(f, []byte("index"), 0o644); err != nil {
		t.Fatal(err)
	}
	long := time.Now().Add(-48 * time.Hour)
	os.Chtimes(f, long, long)
	os.Chtimes(old, long, long)

	result, err := RunVerify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if result.SnapshotsSkipped != 0 || len(result.Errors) != 1 {
		t.Fatalf("skipped=%d errors=%v; an old backup with no manifest must be an error", result.SnapshotsSkipped, result.Errors)
	}
}

// A finished backup whose index.json was just deleted is reported at once: the
// deletion changes the folder's time, so the folder's time is not used.
func TestRunVerifyReportsAManifestJustDeleted(t *testing.T) {
	dir, cs := setupVerifyStore(t)
	chunk := []byte("a-chunk")
	d := hexDigest(chunk)
	cs.PutChunk(d, chunk)
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z", map[string][]byte{"disk0.fidx": indexBytes(t, []string{d}, ".fidx")}, 1)
	snap := filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
	long := time.Now().Add(-48 * time.Hour)
	os.Chtimes(filepath.Join(snap, "disk0.fidx"), long, long)
	if err := os.Remove(filepath.Join(snap, "index.json")); err != nil {
		t.Fatal(err)
	}
	result, err := RunVerify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 1 || result.SnapshotsSkipped != 0 {
		t.Fatalf("skipped=%d errors=%v; a deleted manifest must be reported", result.SnapshotsSkipped, result.Errors)
	}
}

type fakeSessions []string

func (f fakeSessions) ActiveSnapDirs() []string             { return f }
func (f fakeSessions) OldestActiveStart() (time.Time, bool) { return time.Time{}, len(f) > 0 }

// An upload still running is never damage, however long its folder has been
// quiet: one big file's index is uploaded only after all its chunks.
func TestRunVerifySkipsALongUploadInProgress(t *testing.T) {
	dir, _ := setupVerifyStore(t)
	snap := filepath.Join(dir, "host", "srv", "2026-05-01T12:00:00Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	long := time.Now().Add(-48 * time.Hour)
	os.Chtimes(snap, long, long)
	result, err := RunVerifyWithSessions(dir, nil, fakeSessions{snap}, VerifyOptions{Full: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 0 || result.SnapshotsSkipped != 1 {
		t.Fatalf("skipped=%d errors=%v; a live upload must be skipped", result.SnapshotsSkipped, result.Errors)
	}
}

// Only a backup that disappeared while verify read it is skipped. One that is
// still there but lost its index.json is reported.
func TestRunVerifyReportsAManifestLostDuringVerify(t *testing.T) {
	dir, cs := setupVerifyStore(t)
	chunk := []byte("a-chunk")
	d := hexDigest(chunk)
	cs.PutChunk(d, chunk)
	createSnapshot(t, dir, "vm", "100", "2026-05-01T12:00:00Z", map[string][]byte{"disk0.fidx": indexBytes(t, []string{d}, ".fidx")}, 1)
	snap := filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
	beforeSnapshotVerify = func(s string) {
		if s == snap {
			os.Remove(filepath.Join(snap, "index.json"))
		}
	}
	defer func() { beforeSnapshotVerify = nil }()
	result, err := RunVerify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if result.SnapshotsSkipped != 0 || len(result.Errors) == 0 {
		t.Fatalf("skipped=%d errors=%v; a backup that lost its manifest must be reported", result.SnapshotsSkipped, result.Errors)
	}
}

// Two spellings of one datastore folder (here a symlink) share the verify lock.
func TestVerifyLockIsPerFolderNotPerSpelling(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "same-store")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("symlinks not available")
	}
	unlock := lockVerify(dir)
	got := make(chan struct{})
	go func() { lockVerify(link)(); close(got) }()
	select {
	case <-got:
		unlock()
		t.Fatal("a second spelling of the same folder took the verify lock at once")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	<-got
}
