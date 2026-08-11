package datastore

import (
	"os"
	"path/filepath"
	"testing"
)

// countBackupFiles used to walk the whole datastore, .chunks included — 65536
// shard directories and every deduplicated blob — on every status request. It
// must count real backup indexes and never descend into .chunks (EBS-178).
func TestCountBackupFilesSkipsChunks(t *testing.T) {
	root := t.TempDir()

	mustWrite(t, filepath.Join(root, "vm", "100", "2026-08-10T00:00:00Z", "drive-scsi0.fidx"))
	mustWrite(t, filepath.Join(root, "ct", "200", "2026-08-10T00:00:00Z", "root.didx"))
	mustWrite(t, filepath.Join(root, "host", "srv", "2026-08-10T00:00:00Z", "notes.txt"))

	// A blob under .chunks whose name would match the index suffixes if the walk
	// ever descended there. Nothing in .chunks may ever be counted.
	mustWrite(t, filepath.Join(root, ".chunks", "00ff", "deadbeef.fidx"))
	mustWrite(t, filepath.Join(root, ".chunks", "1a2b", "cafebabe"))

	if got := countBackupFiles(root); got != 2 {
		t.Fatalf("countBackupFiles = %d, want 2 (the two real indexes; nothing from .chunks)", got)
	}
}

func TestCountBackupFilesStillFindsIndexesAtDepth(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "vm", "101", "snap-a", "disk.fidx"))
	mustWrite(t, filepath.Join(root, "vm", "101", "snap-b", "disk.FIDX")) // case-insensitive
	mustWrite(t, filepath.Join(root, "vm", "102", "snap-c", "disk.didx"))

	if got := countBackupFiles(root); got != 3 {
		t.Fatalf("countBackupFiles = %d, want 3", got)
	}
}

func mustWrite(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}
