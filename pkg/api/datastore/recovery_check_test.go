package datastore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func recoveryCheckOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var o struct {
		RecoveryCheck string `json:"recovery_check"`
	}
	if err := json.Unmarshal(decode(t, rec).Data, &o); err != nil {
		t.Fatal(err)
	}
	return o.RecoveryCheck
}

func TestRecoveryCheckDefaultsToWeeklyAndRoundTrips(t *testing.T) {
	_, mux := setupWithStore(t, "main", t.TempDir())
	if got := recoveryCheckOf(t, callJSON(t, mux, http.MethodGet, "/api/datastores/main/options", nil)); got != "weekly" {
		t.Fatalf("default = %q, want weekly", got)
	}
	for _, want := range append([]string{"off"}, ds.Schedules...) {
		rec := callJSON(t, mux, http.MethodPut, "/api/datastores/main/options", map[string]string{"recovery_check": want})
		if got := recoveryCheckOf(t, rec); got != want {
			t.Fatalf("put %q answered %q", want, got)
		}
		if got := recoveryCheckOf(t, callJSON(t, mux, http.MethodGet, "/api/datastores/main/options", nil)); got != want {
			t.Fatalf("read back %q, want %q", got, want)
		}
	}
}

func TestRecoveryCheckRefusesInvalidValues(t *testing.T) {
	_, mux := setupWithStore(t, "main", t.TempDir())
	for _, bad := range []string{"0 2 * * *", "", "yearly", "enabled"} {
		rec := callJSON(t, mux, http.MethodPut, "/api/datastores/main/options", map[string]string{"recovery_check": bad})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%q: status %d, want 400", bad, rec.Code)
		}
		if msg := decode(t, rec).Error; !strings.Contains(msg, "off") {
			t.Fatalf("%q: message %q does not name valid values", bad, msg)
		}
	}
	if got := recoveryCheckOf(t, callJSON(t, mux, http.MethodGet, "/api/datastores/main/options", nil)); got != "weekly" {
		t.Fatalf("a refused value changed recovery_check to %q", got)
	}
}
