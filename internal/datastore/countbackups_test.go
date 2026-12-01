package datastore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A backup is a finished snapshot, not an index file. An agent backup of 7
// files writes 7 .didx files, and counting those showed "Backups 30" after 4
// backups. The walk must also never descend into .chunks (EBS-178).
func TestBackupTotalsCountsFinishedBackupsNotIndexFiles(t *testing.T) {
	root := t.TempDir()

	agent := filepath.Join(root, "host", "imac", "2026-12-01T21:09:57Z")
	for _, f := range []string{"a.didx", "b.didx", "c.didx"} {
		writeDidx(t, filepath.Join(agent, f), 1000)
	}
	finishSnapshot(t, agent)
	vm := filepath.Join(root, "vm", "100", "2026-08-10T00:00:00Z")
	writeFidx(t, filepath.Join(vm, "drive-scsi0.fidx"), 8<<20)
	finishSnapshot(t, vm)

	// Still uploading: no index.json, so not a backup and no data yet.
	writeDidx(t, filepath.Join(root, "ct", "200", "2026-12-01T22:00:00Z", "root.didx"), 5000)
	// Nothing in .chunks may ever be counted.
	mustWrite(t, filepath.Join(root, ".chunks", "00ff", "deadbeef.fidx"))
	mustWrite(t, filepath.Join(root, ".chunks", "00ff", "index.json"))

	count, data := backupTotals(root)
	if count != 2 {
		t.Fatalf("backups = %d, want 2 (two finished snapshots)", count)
	}
	if want := int64(3*1000 + 8<<20); data != want {
		t.Fatalf("data = %d, want %d (what the indexes describe, not their own size)", data, want)
	}
}

// The ratio is the data backed up over the chunk bytes stored. It used the
// index files' size, so a well-deduplicated store showed 0.00x.
func TestStatusDedupRatioUsesTheDataBackedUp(t *testing.T) {
	root := t.TempDir()
	for _, ts := range []string{"2026-12-01T21:09:57Z", "2026-12-01T21:14:04Z"} {
		snap := filepath.Join(root, "host", "imac", ts)
		writeDidx(t, filepath.Join(snap, "big.bin.didx"), 52428800)
		finishSnapshot(t, snap)
	}
	// The chunk scan has finished: 50 MiB of chunks on disk.
	chunkCache.mu.Lock()
	chunkCache.entries[root] = chunkStats{count: 1, bytes: 52428800, at: time.Now(), computed: true}
	chunkCache.mu.Unlock()

	st, err := GetStatus(root)
	if err != nil {
		t.Fatal(err)
	}
	if st.BackupCount != 2 {
		t.Fatalf("BackupCount = %d, want 2", st.BackupCount)
	}
	if st.DedupRatio != 2 || st.GC.DedupFactor != 2 {
		t.Fatalf("DedupRatio = %v, DedupFactor = %v, want 2 (100 MiB backed up in 50 MiB)", st.DedupRatio, st.GC.DedupFactor)
	}
}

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
	writeBytes(t, path, buf.Bytes())
}

func writeFidx(t *testing.T, path string, size uint64) {
	t.Helper()
	chunk := uint64(4 << 20)
	var buf bytes.Buffer
	if err := bkp.WriteFixedIndex(&buf, size, chunk, make([][32]byte, (size+chunk-1)/chunk)); err != nil {
		t.Fatal(err)
	}
	writeBytes(t, path, buf.Bytes())
}

func finishSnapshot(t *testing.T, snap string) {
	t.Helper()
	writeBytes(t, filepath.Join(snap, "index.json"), []byte("{}"))
}

func writeBytes(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, path string) {
	t.Helper()
	writeBytes(t, path, []byte("x"))
}
