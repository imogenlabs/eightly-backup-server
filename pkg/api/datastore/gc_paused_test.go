package datastore

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

func postTo(t *testing.T, mux http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// EBS-220: with a backup gone that the server did not remove, both buttons
// answer 409 and say why, and the owner's "carry on" is taken only for the
// pause the page showed.
func TestButtonsAnswerPausedUntilTheOwnerAccepts(t *testing.T) {
	store := t.TempDir()
	if err := bkp.NewChunkStore(store).Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bkp.CloseAllChunkIndexes() })
	for _, id := range []string{"app", "db"} {
		snap := filepath.Join(store, "host", id, "2026-05-01T10:00:00Z")
		os.MkdirAll(snap, 0o755)
		os.WriteFile(filepath.Join(snap, "index.json"), []byte(`{"backup_type":"host","backup_id":"`+id+`","files":[]}`), 0o644)
	}
	_, mux := setupWithStore(t, "main", store)

	if rec := postTo(t, mux, "/api/datastores/main/gc", ""); rec.Code != http.StatusOK {
		t.Fatalf("first collection: %d %s", rec.Code, rec.Body)
	}
	if err := os.RemoveAll(filepath.Join(store, "host", "db")); err != nil {
		t.Fatal(err)
	}

	rec := postTo(t, mux, "/api/datastores/main/gc", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("collection with a backup gone: %d %s", rec.Code, rec.Body)
	}
	resp := decode(t, rec)
	var paused struct {
		Paused  bool     `json:"paused"`
		Key     string   `json:"key"`
		Reasons []string `json:"reasons"`
	}
	if err := json.Unmarshal(resp.Data, &paused); err != nil {
		t.Fatal(err)
	}
	if !paused.Paused || paused.Key == "" || len(paused.Reasons) != 1 || !strings.Contains(paused.Reasons[0], "host/db") || !strings.Contains(resp.Error, "nothing was deleted") {
		t.Fatalf("the answer does not describe the pause: %+v %q", paused, resp.Error)
	}

	if rec := postTo(t, mux, "/api/datastores/main/prune", `{"backup_type":"host","backup_id":"app","keep_last":1}`); rec.Code != http.StatusConflict {
		t.Fatalf("prune while paused: %d %s", rec.Code, rec.Body)
	}
	// A refused prune has not changed the retention the scheduled pass applies.
	if got, _ := bkp.LoadRetentions(store); len(got) != 0 {
		t.Fatalf("a refused prune still saved its retention: %+v", got)
	}

	// The datastore page reads the pause from the status.
	req := httptest.NewRequest(http.MethodGet, "/api/datastores/main/status", nil)
	srec := httptest.NewRecorder()
	mux.ServeHTTP(srec, req)
	if !strings.Contains(srec.Body.String(), `"paused":{`) || !strings.Contains(srec.Body.String(), paused.Key) {
		t.Fatalf("status does not carry the pause: %s", srec.Body)
	}

	if rec := postTo(t, mux, "/api/datastores/main/gc-accept", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("accept with no key: %d", rec.Code)
	}
	if rec := postTo(t, mux, "/api/datastores/main/gc-accept", `{"key":"not-what-was-shown"}`); rec.Code != http.StatusConflict {
		t.Fatalf("accept of another pause: %d %s", rec.Code, rec.Body)
	}
	if rec := postTo(t, mux, "/api/datastores/main/gc", ""); rec.Code != http.StatusConflict {
		t.Fatalf("a refused accept let the collection run: %d", rec.Code)
	}
	if rec := postTo(t, mux, "/api/datastores/main/gc-accept", `{"key":"`+paused.Key+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("accept: %d %s", rec.Code, rec.Body)
	}
	if rec := postTo(t, mux, "/api/datastores/main/gc", ""); rec.Code != http.StatusOK {
		t.Fatalf("collection after the owner accepted: %d %s", rec.Code, rec.Body)
	}
}
