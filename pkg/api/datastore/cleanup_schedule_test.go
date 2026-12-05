package datastore

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func callJSON(t *testing.T, mux http.Handler, method, url string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, url, r))
	return rec
}

func cleanStorePath(t *testing.T) string {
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

func cleanupScheduleOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var o struct {
		CleanupSchedule string `json:"cleanup_schedule"`
	}
	if err := json.Unmarshal(decode(t, rec).Data, &o); err != nil {
		t.Fatal(err)
	}
	return o.CleanupSchedule
}

func TestCleanupScheduleDefaultsToDailyAndRoundTrips(t *testing.T) {
	_, mux := setupWithStore(t, "main", t.TempDir())
	if got := cleanupScheduleOf(t, callJSON(t, mux, http.MethodGet, "/api/datastores/main/options", nil)); got != "daily" {
		t.Fatalf("default = %q, want daily", got)
	}
	for _, want := range ds.Schedules {
		rec := callJSON(t, mux, http.MethodPut, "/api/datastores/main/options", map[string]string{"cleanup_schedule": want})
		if got := cleanupScheduleOf(t, rec); got != want {
			t.Fatalf("put %q answered %q", want, got)
		}
		if got := cleanupScheduleOf(t, callJSON(t, mux, http.MethodGet, "/api/datastores/main/options", nil)); got != want {
			t.Fatalf("read back %q, want %q", got, want)
		}
	}
}

func TestCleanupScheduleRefusesAnInvalidValue(t *testing.T) {
	_, mux := setupWithStore(t, "main", t.TempDir())
	for _, bad := range []string{"0 2 * * *", "", "yearly"} {
		rec := callJSON(t, mux, http.MethodPut, "/api/datastores/main/options", map[string]string{"cleanup_schedule": bad})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%q: status %d, want 400", bad, rec.Code)
		}
		if msg := decode(t, rec).Error; !strings.Contains(msg, "hourly, daily, weekly, monthly") {
			t.Fatalf("%q: message %q does not name the valid values", bad, msg)
		}
	}
	if got := cleanupScheduleOf(t, callJSON(t, mux, http.MethodGet, "/api/datastores/main/options", nil)); got != "daily" {
		t.Fatalf("a refused value changed the schedule to %q", got)
	}
}

func TestOptionsChangeCountsAsADatastoreChange(t *testing.T) {
	dir := cleanStorePath(t)
	_, mux := setupWithStore(t, "main", dir)
	callJSON(t, mux, http.MethodPut, "/api/datastores/main/options", map[string]string{"comment": "hello"})
	if _, ok := bkp.CleanSince(dir); ok {
		t.Fatal("an options change left the datastore counted as clean")
	}
}

func TestPruneGCJobChangesCountAsDatastoreChanges(t *testing.T) {
	jobs := t.TempDir()
	restore := ds.SetJobBasePath(jobs + string(os.PathSeparator))
	t.Cleanup(restore)
	dir := cleanStorePath(t)
	_, mux := setupWithStore(t, "main", dir)

	job := map[string]interface{}{"name": "nightly", "schedule": "daily", "keep_last": 3}
	rec := callJSON(t, mux, http.MethodPost, "/api/datastores/main/prune-gc", job)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := bkp.CleanSince(dir); ok {
		t.Fatal("a new prune policy left the datastore counted as clean")
	}

	if _, err := bkp.RunCleanup(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := bkp.CleanSince(dir); !ok {
		t.Fatal("setup: the datastore is not clean")
	}
	rec = callJSON(t, mux, http.MethodDelete, "/api/datastores/main/prune-gc/nightly", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := bkp.CleanSince(dir); ok {
		t.Fatal("removing a prune policy left the datastore counted as clean")
	}
}

// The skip is reported in the status reply, from memory, and goes away with
// the next change.
func TestStatusReportsASkippedCleanup(t *testing.T) {
	dir := cleanStorePath(t)
	_, mux := setupWithStore(t, "main", dir)
	skipped := func() bool {
		rec := callJSON(t, mux, http.MethodGet, "/api/datastores/main/status", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		return strings.Contains(rec.Body.String(), "cleanup_skipped_since")
	}
	if skipped() {
		t.Fatal("reported a skip that never happened")
	}
	bkp.NoteSkipped(dir)
	if !skipped() {
		t.Fatal("a skipped cleanup is missing from the status reply")
	}
	bkp.MarkChanged(dir)
	if skipped() {
		t.Fatal("the skip is still reported after a change")
	}
}
