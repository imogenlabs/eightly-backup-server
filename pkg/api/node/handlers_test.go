package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func setup(t *testing.T) *http.ServeMux {
	t.Helper()
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("test-store", dir))
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return mux
}

func TestStatusReturnsJSON(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/node/status", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if resp["success"] != true {
		t.Fatal("expected success=true")
	}
	data := resp["data"].(map[string]interface{})
	// hostname and cpu_count should always be present
	if _, ok := data["hostname"]; !ok {
		t.Fatal("expected hostname in status response")
	}
	if _, ok := data["cpu_count"]; !ok {
		t.Fatal("expected cpu_count in status response")
	}
}

func TestStatusMethodNotAllowed(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodPost, "/api/node/status", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestNotesGetEmpty(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/node/notes", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	// On macOS, /var/lib/eightly-backup/notes.txt won't exist,
	// so this returns empty string (the no-file case).
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["success"] != true {
		t.Fatal("expected success=true")
	}
	// data should be empty string
	if resp["data"] != "" {
		t.Fatalf("expected empty notes, got %v", resp["data"])
	}
}

func TestDisksReturnsArray(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/node/disks", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	// On macOS lsblk doesn't exist, so this may return an error.
	// We accept either a valid array or a 500 with an error message.
	if w.Code == http.StatusOK {
		var resp map[string]interface{}
		json.NewDecoder(w.Body).Decode(&resp)
		if resp["success"] != true {
			t.Fatal("expected success=true")
		}
		// data should be an array (possibly nil/empty)
		switch resp["data"].(type) {
		case []interface{}, nil:
			// ok
		default:
			t.Fatalf("expected array or nil, got %T", resp["data"])
		}
	} else if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 200 or 500, got %d", w.Code)
	}
}

func TestDirectoriesReturnsArray(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/node/directories", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	// On macOS, df -T may not work the same, accept 200 or 500.
	if w.Code == http.StatusOK {
		var resp map[string]interface{}
		json.NewDecoder(w.Body).Decode(&resp)
		if resp["success"] != true {
			t.Fatal("expected success=true")
		}
		switch resp["data"].(type) {
		case []interface{}, nil:
			// ok
		default:
			t.Fatalf("expected array or nil, got %T", resp["data"])
		}
	} else if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 200 or 500, got %d", w.Code)
	}
}

func TestChunkStatsReturnsStructure(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/node/chunk-stats", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["success"] != true {
		t.Fatal("expected success=true")
	}
	data := resp["data"].(map[string]interface{})
	for _, key := range []string{"total_chunks", "total_bytes", "total_human", "dedup_ratio"} {
		if _, ok := data[key]; !ok {
			t.Fatalf("expected %s in chunk-stats response", key)
		}
	}
}
