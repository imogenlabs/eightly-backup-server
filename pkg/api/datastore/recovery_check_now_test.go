package datastore

import (
	"net/http"
	"net/http/httptest"
	"testing"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// Test restore now hands the datastore to the scheduler's runner and answers
// at once; the result arrives on the Readiness tab.
func TestRecoveryCheckNowStartsTheCheck(t *testing.T) {
	h, mux := runNowFixture(t, "main")
	var got []string
	h.SetRecoveryCheckRunner(func(c ds.Config) bool { got = append(got, c.Name); return true })

	rec := post(mux, "/api/datastores/main/recovery-check", "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST recovery-check = %d %s, want 202", rec.Code, rec.Body.String())
	}
	if len(got) != 1 || got[0] != "main" {
		t.Fatalf("runner called with %v, want [main]", got)
	}
}

func TestRecoveryCheckNowWhileOneIsRunning(t *testing.T) {
	h, mux := runNowFixture(t, "main")
	h.SetRecoveryCheckRunner(func(ds.Config) bool { return false })
	if rec := post(mux, "/api/datastores/main/recovery-check", ""); rec.Code != http.StatusConflict {
		t.Fatalf("POST while running = %d, want 409", rec.Code)
	}
}

func TestRecoveryCheckNowUnknownDatastoreAndWrongMethod(t *testing.T) {
	h, mux := runNowFixture(t, "main")
	called := false
	h.SetRecoveryCheckRunner(func(ds.Config) bool { called = true; return true })
	if rec := post(mux, "/api/datastores/nope/recovery-check", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown datastore = %d, want 404", rec.Code)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/datastores/main/recovery-check", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", rec.Code)
	}
	if called {
		t.Fatal("runner was called for a refused request")
	}
}
