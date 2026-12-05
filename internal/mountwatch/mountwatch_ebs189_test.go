package mountwatch

import (
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func cleanDisk(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := bkp.NewChunkStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := bkp.RunCleanup(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := bkp.CleanSince(dir); !ok {
		t.Fatal("setup: the datastore is not clean")
	}
	return dir
}

// A disk seen mounted again may have been written elsewhere while it was away.
func TestEBS189_AReconnectedDiskCountsAsAChange(t *testing.T) {
	dir := cleanDisk(t)
	w := newTestWatcher([]ds.Config{{Name: "usb", Path: dir, Removable: true}})
	now := time.Now()

	w.isMounted = func(string) bool { return false }
	w.scan(now)
	if _, ok := bkp.CleanSince(dir); !ok {
		t.Fatal("an unmounted disk was counted as changed")
	}
	w.isMounted = func(string) bool { return true }
	w.scan(now)
	if _, ok := bkp.CleanSince(dir); ok {
		t.Fatal("the disk came back and still counts as clean")
	}
}

// A disk already mounted when the server starts is not a reconnect.
func TestEBS189_ABootPrimeIsNotAChange(t *testing.T) {
	dir := cleanDisk(t)
	w := newTestWatcher([]ds.Config{{Name: "usb", Path: dir, Removable: true}})
	w.isMounted = func(string) bool { return true }
	w.scan(time.Now())
	if _, ok := bkp.CleanSince(dir); !ok {
		t.Fatal("the boot scan counted a mounted disk as changed")
	}
}
