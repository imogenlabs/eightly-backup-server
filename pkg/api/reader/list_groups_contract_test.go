package reader

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata golden files from the real handler")

// The Eight.ly client (eightly-os internal/ebsclient doGet + ListGroups) takes
// the {"success":..,"data":..} envelope apart and unmarshals data into
// []string. This pins the real handler's body for GET /api/reader/{store}/{type}
// to testdata/reader_list_groups.golden.json, the same bytes the Eight.ly repo
// serves from its own test at internal/ebsclient/testdata (EOS-2408 AC4).
// Regenerate with: go test ./pkg/api/reader/ -run TestListGroupsClientContract -update
func TestListGroupsClientContract(t *testing.T) {
	mux, dir := setup(t)
	for _, g := range []string{"vm/web", "vm/box_web", "vm/db", "vm/.chunks"} {
		if err := os.MkdirAll(filepath.Join(dir, g, "2026-09-01T00:00:00Z"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200: %s", w.Code, w.Body.String())
	}
	body := w.Body.Bytes()

	// Decode the way the client does.
	var env struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
		Error   string          `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("body is not the client's envelope: %v: %s", err, body)
	}
	if !env.Success {
		t.Fatalf("success = false: %s", body)
	}
	var groups []string
	if err := json.Unmarshal(env.Data, &groups); err != nil {
		t.Fatalf("data is not the client's []string: %v: %s", err, body)
	}
	want := []string{"box_web", "db", "web"}
	if len(groups) != len(want) {
		t.Fatalf("groups = %v, want %v", groups, want)
	}
	for i := range want {
		if groups[i] != want[i] {
			t.Fatalf("groups = %v, want %v", groups, want)
		}
	}

	golden := filepath.Join("testdata", "reader_list_groups.golden.json")
	if *updateGolden {
		if err := os.WriteFile(golden, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantBytes, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run with -update to create it): %v", err)
	}
	if !bytes.Equal(body, wantBytes) {
		t.Fatalf("response differs from %s\n got: %s\nwant: %s", golden, body, wantBytes)
	}
}
