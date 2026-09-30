package reader

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// The Eight.ly client (internal/ebsclient ListGroups) asks
// GET /api/reader/{store}/{type} and parses data as a plain []string.
func getGroups(t *testing.T, h http.Handler, path string) (int, []string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusOK {
		return w.Code, nil
	}
	var body struct {
		Data []string `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not the client's []string shape: %v: %s", err, w.Body.String())
	}
	return w.Code, body.Data
}

func TestListGroups(t *testing.T) {
	mux, dir := setup(t)
	for _, g := range []string{"vm/web", "vm/box_web", "vm/db", "host/nas", "vm/.chunks"} {
		if err := os.MkdirAll(filepath.Join(dir, g, "2026-09-01T00:00:00Z"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "vm", "stray-file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	code, got := getGroups(t, mux, "/api/reader/mystore/vm")
	if code != http.StatusOK {
		t.Fatalf("got %d, want 200", code)
	}
	want := []string{"box_web", "db", "web"}
	if len(got) != len(want) {
		t.Fatalf("groups = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("groups = %v, want %v", got, want)
		}
	}
	if _, host := getGroups(t, mux, "/api/reader/mystore/host"); len(host) != 1 || host[0] != "nas" {
		t.Fatalf("host groups = %v, want [nas]", host)
	}
}

func TestListGroupsEmptyTypeIsEmptyArray(t *testing.T) {
	mux, _ := setup(t)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200: %s", w.Code, w.Body.String())
	}
	var body map[string]json.RawMessage
	json.Unmarshal(w.Body.Bytes(), &body)
	if string(body["data"]) != "[]" {
		t.Fatalf("data = %s, want []", body["data"])
	}
}

func TestListGroupsUnknownStore404(t *testing.T) {
	mux, _ := setup(t)
	if code, _ := getGroups(t, mux, "/api/reader/nope/vm"); code != http.StatusNotFound {
		t.Fatalf("got %d, want 404", code)
	}
}

func TestListGroupsRejectsBadType(t *testing.T) {
	mux, _ := setup(t)
	if code, _ := getGroups(t, mux, "/api/reader/mystore/%2e%2e"); code != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", code)
	}
}

func TestListGroupsCrossTenantDenied(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "vm", "secret-box", "2026-09-01T00:00:00Z"), 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := ds.NewTestManager(ds.Config{Name: "victimstore", Path: dir, Owner: "alice"})
	inner := http.NewServeMux()
	NewHandler(mgr).RegisterRoutes(inner)

	if code, got := getGroups(t, userCtx(inner, "alice"), "/api/reader/victimstore/vm"); code != http.StatusOK || len(got) != 1 {
		t.Fatalf("owner: %d %v, want 200 [secret-box]", code, got)
	}
	w := httptest.NewRecorder()
	userCtx(inner, "mallory").ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/reader/victimstore/vm", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("non-owner got %d, want 404", w.Code)
	}
	if b := w.Body.String(); strings.Contains(b, "secret-box") {
		t.Fatalf("group name leaked: %s", b)
	}
}
