package watchdog

import (
	"errors"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// EBS-187 AC7. The watchdog lists a datastore's backup folders on its first
// round and again only when something has changed, so an idle datastore on a
// disk array is not read every 30 minutes.
func TestAnIdleDatastoreIsListedOnce(t *testing.T) {
	store := ds.TestConfig("store", t.TempDir())
	w := New(ds.NewTestManager(store), nil)
	now := time.Now()
	listed := 0
	var fail error
	w.list = func(string) ([]ds.BackupGroup, error) {
		listed++
		if fail != nil {
			return nil, fail
		}
		return []ds.BackupGroup{{BackupType: "vm", BackupID: "100", LastBackup: now}}, nil
	}

	w.scan(now)
	w.scan(now.Add(30 * time.Minute))
	w.scan(now.Add(time.Hour))
	if listed != 1 {
		t.Fatalf("an unchanged datastore was listed %d times", listed)
	}

	bkp.MarkChanged(store.Path)
	w.scan(now.Add(90 * time.Minute))
	if listed != 2 {
		t.Fatalf("a change was not followed by a new listing: %d", listed)
	}

	// A listing that fails is not kept: the next round tries again.
	bkp.MarkChanged(store.Path)
	fail = errors.New("disk away")
	w.scan(now.Add(2 * time.Hour))
	fail = nil
	w.scan(now.Add(150 * time.Minute))
	if listed != 4 {
		t.Fatalf("a failed listing was not retried: %d", listed)
	}
}

// The kept listing still ages: a group that goes a day without a backup is
// reported, after one fresh look to confirm, and then left alone again.
func TestAStaleGroupIsConfirmedOnDiskThenReportedOnce(t *testing.T) {
	store := ds.TestConfig("store", t.TempDir())
	w := New(ds.NewTestManager(store), nil)
	now := time.Now()
	listed := 0
	w.list = func(string) ([]ds.BackupGroup, error) {
		listed++
		return []ds.BackupGroup{{BackupType: "vm", BackupID: "100", LastBackup: now}}, nil
	}
	alerts := 0
	w.notify = func(string, ds.BackupGroup, time.Duration) { alerts++ }

	w.scan(now)
	w.scan(now.Add(25 * time.Hour))
	w.scan(now.Add(26 * time.Hour))
	w.scan(now.Add(27 * time.Hour))
	if alerts != 1 {
		t.Fatalf("a stale group raised %d alerts", alerts)
	}
	if listed != 2 {
		t.Fatalf("the folders were listed %d times; want the first look and one to confirm", listed)
	}
}

// A listing taken while a group's newest backup was still being finished must
// not lead to an alert a day later: the confirming look finds the backup.
func TestAKeptListingAloneNeverRaisesAnAlert(t *testing.T) {
	store := ds.TestConfig("store", t.TempDir())
	w := New(ds.NewTestManager(store), nil)
	now := time.Now()
	last := now
	w.list = func(string) ([]ds.BackupGroup, error) {
		return []ds.BackupGroup{{BackupType: "vm", BackupID: "100", LastBackup: last}}, nil
	}
	alerts := 0
	w.notify = func(string, ds.BackupGroup, time.Duration) { alerts++ }

	w.scan(now)
	last = now.Add(20 * time.Hour) // on disk, but the kept listing predates it
	w.scan(now.Add(25 * time.Hour))
	if alerts != 0 {
		t.Fatal("an alert was raised from a listing that was out of date")
	}
}

// A group listed while its first backup was still being finished has no
// backup time yet. Publishing the backup moves the counter, so the next round
// lists again and the group is watched from then on; an empty group that
// nothing is uploading to does not keep the datastore being listed.
func TestAFirstBackupIsSeenOnceItIsPublished(t *testing.T) {
	store := ds.TestConfig("store", t.TempDir())
	w := New(ds.NewTestManager(store), nil)
	now := time.Now()
	var last time.Time
	listed := 0
	w.list = func(string) ([]ds.BackupGroup, error) {
		listed++
		return []ds.BackupGroup{{BackupType: "vm", BackupID: "100", LastBackup: last}}, nil
	}
	alerts := 0
	w.notify = func(string, ds.BackupGroup, time.Duration) { alerts++ }

	w.scan(now)
	w.scan(now.Add(30 * time.Minute))
	if listed != 1 {
		t.Fatalf("an empty group kept the datastore being listed: %d", listed)
	}
	last = now
	bkp.NoteSnapshotPublished(store.Path, store.Path+"/vm/100/2026-05-01T12:00:00Z")
	w.scan(now.Add(time.Hour))
	if listed != 2 {
		t.Fatalf("a published backup was not followed by a new listing: %d", listed)
	}
	w.scan(now.Add(26 * time.Hour))
	if alerts != 1 {
		t.Fatalf("a first backup that went stale raised %d alerts", alerts)
	}
}
