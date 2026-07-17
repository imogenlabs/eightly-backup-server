package datastore

import (
	"os"
	"testing"
)

// EBS-149. Job files are keyed by datastore NAME. Manager.Delete removed the
// config entry but left the three job JSONs behind, so a datastore later
// created with the same name silently inherited the dead one's jobs — including
// sync jobs pointing at another tenant's remote.
//
// SABOTAGE: remove the DeleteJobStores call in Manager.Delete -> RED.
func TestDelete_RemovesJobFilesSoReusedNameStartsClean(t *testing.T) {
	dir := t.TempDir()
	defer SetJobBasePath(dir + "/")()

	m := NewTestManagerWithPath(dir+"/datastores.json", TestConfig("shared", dir+"/data"))

	// Give the datastore a full set of jobs.
	jm, err := NewJobManager("shared")
	if err != nil {
		t.Fatalf("job manager: %v", err)
	}
	if _, err := jm.PruneGC.Create(PruneGCJob{Name: "p", Schedule: "daily"}); err != nil {
		t.Fatalf("seed prune job: %v", err)
	}
	if _, err := jm.SyncJobs.Create(SyncJob{Name: "s", Schedule: "daily", Remote: "someone-elses-remote"}); err != nil {
		t.Fatalf("seed sync job: %v", err)
	}
	if _, err := jm.VerifyJobs.Create(VerifyJob{Name: "v", Schedule: "daily"}); err != nil {
		t.Fatalf("seed verify job: %v", err)
	}

	// All three files exist on disk now.
	for _, path := range []string{PruneGCStorePath("shared"), SyncJobStorePath("shared"), VerifyJobStorePath("shared")} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected job file %s: %v", path, err)
		}
	}

	if err := m.Delete("shared"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// The job files must be gone, so a recreated "shared" starts empty.
	for _, path := range []string{PruneGCStorePath("shared"), SyncJobStorePath("shared"), VerifyJobStorePath("shared")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("job file %s survived datastore delete (err=%v)", path, err)
		}
	}

	jm2, err := NewJobManager("shared")
	if err != nil {
		t.Fatalf("job manager after recreate: %v", err)
	}
	if n := len(jm2.SyncJobs.List()); n != 0 {
		t.Fatalf("recreated datastore inherited %d sync job(s) from the deleted one", n)
	}
}

// A datastore with no jobs must delete cleanly — missing files are not an error.
func TestDelete_NoJobFilesIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	defer SetJobBasePath(dir + "/")()

	m := NewTestManagerWithPath(dir+"/datastores.json", TestConfig("empty", dir+"/data"))
	if err := m.Delete("empty"); err != nil {
		t.Fatalf("delete of a datastore with no jobs errored: %v", err)
	}
}
