package watchdog

import (
	"errors"
	"testing"
	"time"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// A listing that could not read every folder is used for that round's
// warnings but not kept: with nothing changed, the next round lists again, so
// a group that was unreadable is warned about once it can be read.
func TestAnIncompleteListingIsUsedButNotKept(t *testing.T) {
	store := ds.TestConfig("store", t.TempDir())
	w := New(ds.NewTestManager(store), nil)
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	var warned []string
	w.notify = func(_ string, g ds.BackupGroup, _ time.Duration) {
		warned = append(warned, g.BackupType+"/"+g.BackupID)
	}
	listed := 0
	readable := false
	w.list = func(string) ([]ds.BackupGroup, error) {
		listed++
		seen := []ds.BackupGroup{{BackupType: "ct", BackupID: "200", LastBackup: old}}
		if !readable {
			return seen, &ds.IncompleteListing{Path: "vm", Err: errors.New("input/output error")}
		}
		return append(seen, ds.BackupGroup{BackupType: "vm", BackupID: "100", LastBackup: old}), nil
	}

	w.scan(now)
	if len(warned) != 1 || warned[0] != "ct/200" {
		t.Fatalf("the readable group was not warned about from a partial listing: %v", warned)
	}

	readable = true
	w.scan(now.Add(30 * time.Minute))
	if listed != 2 {
		t.Fatalf("a partial listing was kept; listed %d times", listed)
	}
	if len(warned) != 2 || warned[1] != "vm/100" {
		t.Fatalf("the group that became readable was never warned about: %v", warned)
	}

	// Complete now, so it is kept again and an idle datastore is left alone.
	w.scan(now.Add(time.Hour))
	if listed != 2 {
		t.Fatalf("a complete listing was not kept; listed %d times", listed)
	}
}
