package datastore

import (
	"bytes"
	"os"
	"testing"
)

// EBS-187. The scheduler looks at every datastore's jobs once a minute. The
// job lists are read from disk once and shared after that, so the look opens
// no file.
func TestJobListsAreReadFromDiskOnce(t *testing.T) {
	dir := t.TempDir()
	defer SetJobBasePath(dir + "/")()

	jm, err := NewJobManager("store")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jm.VerifyJobs.Create(VerifyJob{Name: "nightly", Schedule: "daily"}); err != nil {
		t.Fatal(err)
	}
	// Were the file read again, the job would be gone.
	if err := os.Remove(VerifyJobStorePath("store")); err != nil {
		t.Fatal(err)
	}
	again, err := NewJobManager("store")
	if err != nil {
		t.Fatal(err)
	}
	if again != jm {
		t.Fatal("a second manager was built for the same datastore")
	}
	if jobs := again.VerifyJobs.List(); len(jobs) != 1 || jobs[0].Name != "nightly" {
		t.Fatalf("the job list was read from disk again: %+v", jobs)
	}
}

// A next run time set without persist changes what everyone sees and leaves
// the file alone; the next saved change carries it to disk.
func TestMutateWithoutPersistLeavesTheFileAlone(t *testing.T) {
	dir := t.TempDir()
	defer SetJobBasePath(dir + "/")()

	jm, err := NewJobManager("store")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jm.VerifyJobs.Create(VerifyJob{Name: "nightly", Schedule: "daily", NextRun: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	path := VerifyJobStorePath("store")
	before, _ := os.ReadFile(path)

	if err := jm.VerifyJobs.Mutate("nightly", func(j *VerifyJob) { j.NextRun = "2026-01-02T00:00:00Z" }, false); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the file was written")
	}
	if got := jm.VerifyJobs.List()[0].NextRun; got != "2026-01-02T00:00:00Z" {
		t.Fatalf("the change is not visible: %q", got)
	}

	if _, err := jm.VerifyJobs.Create(VerifyJob{Name: "weekly", Schedule: "weekly"}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); !bytes.Contains(after, []byte("2026-01-02T00:00:00Z")) {
		t.Fatalf("the next saved change did not carry it: %s", after)
	}

	if err := jm.VerifyJobs.Mutate("nightly", func(j *VerifyJob) { j.Name = "other" }, true); err == nil {
		t.Fatal("a job was renamed")
	}
	if err := jm.VerifyJobs.Mutate("gone", func(j *VerifyJob) {}, true); err == nil {
		t.Fatal("a job that does not exist was changed")
	}
}

// A run that finishes after its datastore was deleted must not write the job
// file back (EBS-149), and a datastore made later under the name starts empty.
func TestJobsOfADeletedDatastoreAreNotWrittenBack(t *testing.T) {
	dir := t.TempDir()
	defer SetJobBasePath(dir + "/")()

	jm, err := NewJobManager("store")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jm.VerifyJobs.Create(VerifyJob{Name: "nightly", Schedule: "daily"}); err != nil {
		t.Fatal(err)
	}
	if err := DeleteJobStores("store"); err != nil {
		t.Fatal(err)
	}
	if err := jm.VerifyJobs.Mutate("nightly", func(j *VerifyJob) { j.NextRun = "2026-01-02T00:00:00Z" }, true); err == nil {
		t.Fatal("a deleted datastore's job was saved")
	}
	if _, err := os.Stat(VerifyJobStorePath("store")); !os.IsNotExist(err) {
		t.Fatalf("the job file came back: %v", err)
	}
	fresh, err := NewJobManager("store")
	if err != nil {
		t.Fatal(err)
	}
	if jobs := fresh.VerifyJobs.List(); len(jobs) != 0 {
		t.Fatalf("a new datastore inherited jobs: %+v", jobs)
	}
}

// The list is shared, so a job that could not be removed on disk must stay in
// it: otherwise it would vanish from the dashboard and stop running.
func TestAJobThatCouldNotBeDeletedOnDiskStaysInTheList(t *testing.T) {
	dir := t.TempDir()
	defer SetJobBasePath(dir + "/")()

	jm, err := NewJobManager("store")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jm.VerifyJobs.Create(VerifyJob{Name: "nightly", Schedule: "daily"}); err != nil {
		t.Fatal(err)
	}
	jm.VerifyJobs.retire() // every save now fails
	if err := jm.VerifyJobs.Delete("nightly"); err == nil {
		t.Fatal("the delete reported success")
	}
	if jobs := jm.VerifyJobs.List(); len(jobs) != 1 || jobs[0].Name != "nightly" {
		t.Fatalf("the job left the list: %+v", jobs)
	}
}
