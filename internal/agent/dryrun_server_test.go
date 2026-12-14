//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// TestDryRunRestore_RealAgentBackupOnDisk runs the real agent Backup into a
// real server datastore and then verifies the resulting snapshot directly from
// disk with backup.NewDryRunSource and DryRunRestore (no network).
func TestDryRunRestore_RealAgentBackupOnDisk(t *testing.T) {
	cfg, storeDir := liveServer(t)
	srcDir := t.TempDir()
	files := map[string]string{
		"one/config.json":  "first",
		"two/config.json":  "second",
		"one/a__b.txt":     "double underscore",
		"one/100%_done.md": "percent",
		"one/big.bin":      strings.Repeat("payload-", 5000),
	}
	for rel, body := range files {
		write(t, filepath.Join(srcDir, rel), body)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "one", "empty_dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("config.json", filepath.Join(srcDir, "one", "latest")); err != nil {
		t.Fatal(err)
	}
	cfg.Paths = []string{filepath.Join(srcDir, "one"), filepath.Join(srcDir, "two")}

	bres, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}

	dsSrc := bkp.NewDryRunSource(storeDir)
	res, err := DryRunRestore(dsSrc, DryRunOptions{
		Datastore:  cfg.Datastore,
		BackupType: "host",
		BackupID:   cfg.BackupID,
		BackupTime: bres.Timestamp,
		MasterKey:  cfg.MasterKey,
	})
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res.Outcome != DryRunAllCameBack {
		t.Fatalf("Outcome = %q, want %q (failed=%+v meta=%+v)", res.Outcome, DryRunAllCameBack, res.Failed, res.MetaProblems)
	}
	if res.FilesTotal != int64(len(files)) || res.FilesChecked != int64(len(files)) {
		t.Fatalf("FilesTotal=%d FilesChecked=%d, want %d", res.FilesTotal, res.FilesChecked, len(files))
	}
	var wantBytes int64
	for _, body := range files {
		wantBytes += int64(len(body))
	}
	if res.BytesChecked != wantBytes {
		t.Fatalf("BytesChecked = %d, want %d", res.BytesChecked, wantBytes)
	}
	if res.MetadataEntries == 0 {
		t.Fatal("MetadataEntries = 0, want > 0 for real agent backup")
	}
	const wantSummary = "contents rebuilt and matched; folder and permission list read and matched"
	if got := res.Summary(); got != wantSummary {
		t.Fatalf("Summary() = %q, want %q", got, wantSummary)
	}
}
