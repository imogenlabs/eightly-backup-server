package datastore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// EBS-177: a backup group with no completed backup carries a zero LastBackup.
// That zero must never reach a client as an epoch-zero timestamp ("0001-01-01"
// → rendered "Dec 31, 1"). The JSON contract is: omit last_backup entirely for
// empty groups, include it for groups with real snapshots.

// writeSnapshotFile writes a finished backup: its index.json is written last,
// and that time is when the backup finished.
func writeSnapshotFile(t *testing.T, dir string, mtime time.Time) {
	t.Helper()
	writeFidx(t, filepath.Join(dir, "drive-scsi0.fidx"), 8<<20)
	f := filepath.Join(dir, "index.json")
	if err := os.WriteFile(f, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(f, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestListContentEmptyGroupHasZeroLastBackup(t *testing.T) {
	root := t.TempDir()
	// Group directory exists but holds no snapshot dirs — "never backed up".
	if err := os.MkdirAll(filepath.Join(root, "vm", "999"), 0o755); err != nil {
		t.Fatal(err)
	}

	groups, err := ListContent(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("expected 1 group, got %d", len(groups))
	}
	g := groups[0]
	if !g.LastBackup.IsZero() {
		t.Errorf("empty group LastBackup = %v, want zero", g.LastBackup)
	}
	if g.Count != 0 {
		t.Errorf("empty group Count = %d, want 0", g.Count)
	}

	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "last_backup") {
		t.Errorf("empty group JSON must omit last_backup, got %s", b)
	}
	if strings.Contains(string(b), "0001-01-01") {
		t.Errorf("zero time leaked into JSON: %s", b)
	}
}

func TestListContentRealBackupKeepsLastBackup(t *testing.T) {
	root := t.TempDir()
	mtime := time.Date(2026, 8, 9, 14, 30, 0, 0, time.UTC)
	writeSnapshotFile(t, filepath.Join(root, "vm", "300", "2026-08-09T14:30:00Z"), mtime)

	groups, err := ListContent(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("expected 1 group, got %d", len(groups))
	}
	g := groups[0]
	if !g.LastBackup.Equal(mtime) {
		t.Errorf("LastBackup = %v, want %v", g.LastBackup, mtime)
	}
	if g.Count != 1 {
		t.Errorf("Count = %d, want 1", g.Count)
	}

	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	var round struct {
		LastBackup time.Time `json:"last_backup"`
	}
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatal(err)
	}
	if !round.LastBackup.Equal(mtime) {
		t.Errorf("real backup JSON must carry last_backup=%v, got %s", mtime, b)
	}
}

// The Content tab's size is the data the newest backup holds, its count is the
// finished backups, and a snapshot still uploading counts for neither. It
// showed 190.34 KB, the index files on disk, for a 101 MB agent backup.
func TestListContentSizesTheNewestFinishedBackup(t *testing.T) {
	root := t.TempDir()
	group := filepath.Join(root, "host", "imac")
	older := time.Date(2026, 12, 1, 21, 9, 57, 0, time.UTC)
	newer := older.Add(5 * time.Minute)

	writeDidx(t, filepath.Join(group, "2026-12-01T21:09:57Z", "big.bin.didx"), 52428800)
	finishAt(t, filepath.Join(group, "2026-12-01T21:09:57Z"), older)
	writeDidx(t, filepath.Join(group, "2026-12-01T21:14:57Z", "big.bin.didx"), 52428800, 106214964)
	finishAt(t, filepath.Join(group, "2026-12-01T21:14:57Z"), newer)
	// An upload in progress, newer than both: not counted, not sized.
	writeDidx(t, filepath.Join(group, "2026-12-01T21:20:00Z", "big.bin.didx"), 999999999)

	groups, err := ListContent(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("expected 1 group, got %d", len(groups))
	}
	g := groups[0]
	if g.Count != 2 || g.Size != 106214964 || !g.LastBackup.Equal(newer) {
		t.Fatalf("got count %d, size %d, last %v; want 2, 106214964, %v", g.Count, g.Size, g.LastBackup, newer)
	}
}

func finishAt(t *testing.T, snap string, at time.Time) {
	t.Helper()
	finishSnapshot(t, snap)
	if err := os.Chtimes(filepath.Join(snap, "index.json"), at, at); err != nil {
		t.Fatal(err)
	}
}
