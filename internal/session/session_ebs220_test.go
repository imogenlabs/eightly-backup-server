package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// EBS-220: a finished upload goes on the datastore's list of backups at once,
// so cleanup pauses if it vanishes before any collection has seen it.
func TestFinish_ListsTheBackup(t *testing.T) {
	sm, _ := testSessionManager(t)
	snap := finishedSnapshot(t, sm, time.Date(2026, 5, 2, 10, 0, 0, 0, time.UTC))
	store := filepath.Dir(filepath.Dir(filepath.Dir(snap)))
	list := filepath.Join(store, ".ebs-inventory.json")
	data, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "vm/100/2026-05-02T10:00:00Z") {
		t.Fatalf("the finished upload is not on the list: %s", data)
	}
}
