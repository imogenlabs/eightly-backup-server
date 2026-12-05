package datastore

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func verifyJobsMux(t *testing.T) (http.Handler, *ds.JobManager) {
	t.Helper()
	restore := ds.SetJobBasePath(t.TempDir() + string(os.PathSeparator))
	t.Cleanup(restore)
	_, mux := setupWithStore(t, "main", t.TempDir())
	jm, err := ds.NewJobManager("main")
	if err != nil {
		t.Fatal(err)
	}
	return mux, jm
}

func createVerifyJob(t *testing.T, mux http.Handler, body map[string]interface{}) (int, string) {
	t.Helper()
	rec := callJSON(t, mux, http.MethodPost, "/api/datastores/main/verify-jobs", body)
	return rec.Code, rec.Body.String()
}

// AC8: the re-verify age is a whole number of days followed by d, and anything
// else is refused with a message that says what to type.
func TestVerifyJobAgeIsValidatedWhenAJobIsCreated(t *testing.T) {
	for _, bad := range []string{"+30d", "30", "30days", "30D", " 30d", "30d ", "-1d", "1.5d", "01d", "3651d", "10000d", "d", "30m", "1w"} {
		mux, _ := verifyJobsMux(t)
		code, body := createVerifyJob(t, mux, map[string]interface{}{"name": "nightly", "schedule": "daily", "outdated_after": bad})
		if code != http.StatusBadRequest || !strings.Contains(body, "number of days") || !strings.Contains(body, "30d") {
			t.Errorf("%q: got %d %s, want a 400 that says what to use", bad, code, body)
		}
	}
	for _, good := range []string{"", "0d", "1d", "30d", "365d", "3650d"} {
		mux, _ := verifyJobsMux(t)
		if code, body := createVerifyJob(t, mux, map[string]interface{}{"name": "nightly", "schedule": "daily", "outdated_after": good}); code != http.StatusOK {
			t.Errorf("%q: got %d %s, want it accepted", good, code, body)
		}
	}
}

// An old client or jobs file may still send ignore_verified: accepted, ignored.
func TestVerifyJobStillAcceptsTheOldIgnoreVerifiedField(t *testing.T) {
	mux, _ := verifyJobsMux(t)
	code, body := createVerifyJob(t, mux, map[string]interface{}{"name": "nightly", "schedule": "daily", "ignore_verified": true, "outdated_after": "7d"})
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if strings.Contains(body, "ignore_verified") {
		t.Fatalf("the field is still in the reply: %s", body)
	}
	fresh, _ := ds.NewJobManager("main")
	raw, _ := json.Marshal(fresh.VerifyJobs.List())
	if strings.Contains(string(raw), "ignore_verified") {
		t.Fatalf("the field was saved: %s", raw)
	}
}

// The job list says which age each job runs with, including a saved value that
// is not understood, which runs as 30d instead of being hidden.
func TestVerifyJobListCarriesTheAgeInUse(t *testing.T) {
	mux, jm := verifyJobsMux(t)
	for _, j := range []ds.VerifyJob{
		{Name: "unset", Schedule: "daily"},
		{Name: "weekly-check", Schedule: "weekly", OutdatedAfter: "7d"},
		{Name: "old-file", Schedule: "daily", OutdatedAfter: "banana"}, // as an old file may hold; the store does not judge it
	} {
		if _, err := jm.VerifyJobs.Create(j); err != nil {
			t.Fatal(err)
		}
	}
	rec := callJSON(t, mux, http.MethodGet, "/api/datastores/main/verify-jobs", nil)
	var jobs []struct {
		Name       string `json:"name"`
		Saved      string `json:"outdated_after"`
		Effective  string `json:"effective_outdated_after"`
		Understood bool   `json:"outdated_after_understood"`
	}
	if err := json.Unmarshal(decode(t, rec).Data, &jobs); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]interface{}{"unset": {"30d", true}, "weekly-check": {"7d", true}, "old-file": {"30d", false}}
	if len(jobs) != 3 {
		t.Fatalf("%d jobs", len(jobs))
	}
	for _, j := range jobs {
		w := want[j.Name]
		if j.Effective != w[0] || j.Understood != w[1] {
			t.Errorf("%s: effective %q understood %v, want %v", j.Name, j.Effective, j.Understood, w)
		}
	}
}
