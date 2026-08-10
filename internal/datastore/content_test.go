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

func writeSnapshotFile(t *testing.T, dir string, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "backup.img")
	if err := os.WriteFile(f, []byte("data"), 0o644); err != nil {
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
