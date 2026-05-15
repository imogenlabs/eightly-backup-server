package reader

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func setup(t *testing.T) (*http.ServeMux, string) {
	t.Helper()
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("mystore", dir))
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return mux, dir
}

func TestDownloadChunkFound(t *testing.T) {
	mux, dir := setup(t)

	// Put a chunk in the chunk store
	cs := bkp.NewChunkStore(dir)
	cs.Init()

	data := []byte("test chunk payload")
	h := sha256.Sum256(data)
	digest := hex.EncodeToString(h[:])

	dup, err := cs.PutChunk(digest, data)
	if err != nil {
		t.Fatal(err)
	}
	if dup {
		t.Fatal("should not be dup on first put")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/chunk/"+digest, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if w.Body.String() != "test chunk payload" {
		t.Fatalf("expected chunk data, got %q", w.Body.String())
	}
}

func TestDownloadChunkNotFound(t *testing.T) {
	mux, dir := setup(t)

	// Initialize chunk store but don't put any chunks
	cs := bkp.NewChunkStore(dir)
	cs.Init()

	missingDigest := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/chunk/"+missingDigest, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestReadManifest(t *testing.T) {
	mux, dir := setup(t)

	// Create a snapshot dir with a manifest
	snapDir := filepath.Join(dir, "vm", "100", "2026-01-01T00:00:00Z")
	os.MkdirAll(snapDir, 0755)

	manifest := map[string]interface{}{
		"backup_type": "vm",
		"backup_id":   "100",
		"files":       []interface{}{},
		"chunk_count": 0,
		"total_size":  0,
	}
	data, _ := json.Marshal(manifest)
	os.WriteFile(filepath.Join(snapDir, "index.json"), data, 0644)

	req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/2026-01-01T00:00:00Z", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["success"] != true {
		t.Fatalf("expected success=true")
	}
}

func TestDownloadFile(t *testing.T) {
	mux, dir := setup(t)

	snapDir := filepath.Join(dir, "vm", "100", "2026-01-01T00:00:00Z")
	os.MkdirAll(snapDir, 0755)
	os.WriteFile(filepath.Join(snapDir, "data.blob"), []byte("file content"), 0644)

	req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/2026-01-01T00:00:00Z/data.blob", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if w.Body.String() != "file content" {
		t.Fatalf("expected 'file content', got %q", w.Body.String())
	}
}

func TestDownloadFilePathTraversal(t *testing.T) {
	mux, _ := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/2026-01-01T00:00:00Z/../../etc/passwd", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	// The URL path gets cleaned by net/http, but let's test the handler's validation
	// by directly checking a path with ".." in the filename segment
	req2 := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/2026-01-01T00:00:00Z/..%2F..%2Fetc%2Fpasswd", nil)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)

	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestNonGetReturns405(t *testing.T) {
	mux, _ := setup(t)

	req := httptest.NewRequest(http.MethodPost, "/api/reader/mystore/chunk/abc", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}
