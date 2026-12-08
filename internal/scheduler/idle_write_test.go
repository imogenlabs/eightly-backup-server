package scheduler

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// EBS-187 AC7. A scheduled verify that is skipped whole, because nothing
// changed and nothing is due, must not write its next run time: on an install
// whose data folder is on a disk array that write wakes a drive every day.
func TestASkippedVerifyDoesNotWriteItsNextRun(t *testing.T) {
	restore := ds.SetJobBasePath(t.TempDir() + string(os.PathSeparator))
	t.Cleanup(restore)
	store := verifyStore(t, t.Name())
	jm, err := ds.NewJobManager(store.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jm.VerifyJobs.Create(ds.VerifyJob{Name: "nightly", Schedule: "daily"}); err != nil {
		t.Fatal(err)
	}
	dsMgr := ds.NewTestManagerWithPath(filepath.Join(t.TempDir(), "datastores.json"), store)
	s := New(dsMgr, nil, nil)
	now := time.Now()
	s.cleanupLast[cleanupKey(store)] = &now // not the cleanup's turn

	nextRun := func() string { return jm.VerifyJobs.List()[0].NextRun }
	waitFor := func(what string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	idle := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.running) == 0
	}

	// The first run reads the backup, so its next run time is saved.
	s.tick(now)
	waitFor("the first run never finished", func() bool { return nextRun() != "" && idle() })
	path := ds.VerifyJobStorePath(store.Name)
	if saved, _ := os.ReadFile(path); !bytes.Contains(saved, []byte(nextRun())) {
		t.Fatalf("a run that read the datastore did not save its next run: %s", saved)
	}
	if got := verifyLine(store); got != "1 checked, 0 already verified" {
		t.Fatalf("the first run did not read the backup: %q", got)
	}

	// Make it due again. Nothing has changed, so this run is skipped whole.
	const past = "2026-01-01T00:00:00Z"
	if err := jm.VerifyJobs.Mutate("nightly", func(j *ds.VerifyJob) { j.NextRun = past }, true); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(path)
	s.tick(now)
	waitFor("the skipped run never moved its next run on", func() bool { return nextRun() != past && idle() })
	if got := verifyLine(store); got != "0 checked, 1 already verified" {
		t.Fatalf("the second run was not skipped: %q", got)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(saved, after) {
		t.Fatalf("a skipped verify wrote the job file:\n%s", after)
	}
	if due(nextRun(), time.Now().Add(time.Minute)) {
		t.Fatalf("the skipped run is due again at once: %q", nextRun())
	}
}
