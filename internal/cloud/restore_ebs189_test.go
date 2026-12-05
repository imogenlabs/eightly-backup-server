package cloud

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// The chunk is already in the datastore, so the import writes none: moving the
// snapshot into place is the only thing that can tell the next cleanup to look.
func TestEBS189_ImportingASnapshotCountsAsAChange(t *testing.T) {
	tgt := Target{Bucket: "b", Prefix: "ebs"}
	b, mk, _ := signedSnapshot(t, tgt)
	dir := t.TempDir()
	if _, err := importDatastore(context.Background(), b, dir, tgt, mk, nil); err != nil {
		t.Fatal(err)
	}
	// Keep the chunk referenced by another snapshot, then take the imported one away.
	imported := filepath.Join(dir, "host", "node1", "2026-12-01T03:00:00Z")
	other := filepath.Join(dir, "host", "node1", "2026-11-01T03:00:00Z")
	if err := os.Rename(imported, other); err != nil {
		t.Fatal(err)
	}
	// The folder was moved by hand, which cleanup would rightly stop at
	// (EBS-220); this test is about the change mark, so start the list again.
	if err := os.Remove(filepath.Join(dir, ".ebs-inventory.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := bkp.RunCleanup(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := bkp.CleanSince(dir); !ok {
		t.Fatal("setup: the datastore is not clean")
	}

	res, err := importDatastore(context.Background(), b, dir, tgt, mk, nil)
	if err != nil || res.SnapshotsImported != 1 || res.ChunksImported != 0 {
		t.Fatalf("want the snapshot imported with no chunk written: %+v %v", res, err)
	}
	if _, ok := bkp.CleanSince(dir); ok {
		t.Fatal("a snapshot was imported and the datastore still counts as clean")
	}
}
