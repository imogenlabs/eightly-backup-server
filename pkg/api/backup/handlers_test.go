package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/session"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func setup(t *testing.T) (*Handler, *http.ServeMux) {
	t.Helper()
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("test-store", dir))
	sessions := session.NewSessionManager(mgr)
	h := NewHandler(sessions, mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return h, mux
}

func createSession(t *testing.T, mux *http.ServeMux) string {
	t.Helper()
	body := `{"store":"test-store","backup_type":"vm","backup_id":"100","backup_time":"2026-01-01T00:00:00Z"}`
	req := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create session: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Success bool `json:"success"`
		Data    struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Data.ID == "" {
		t.Fatal("create session returned empty ID")
	}
	return resp.Data.ID
}

func TestCreateSession(t *testing.T) {
	_, mux := setup(t)
	body := `{"store":"test-store","backup_type":"vm","backup_id":"100","backup_time":"2026-01-01T00:00:00Z"}`
	req := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["success"] != true {
		t.Fatalf("expected success=true, got %v", resp["success"])
	}
	data := resp["data"].(map[string]interface{})
	if data["id"] == nil || data["id"] == "" {
		t.Fatal("expected session ID in response")
	}
}

func TestCreateSessionInvalidJSON(t *testing.T) {
	_, mux := setup(t)
	req := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewBufferString("{not json"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestCreateSessionUnknownDatastore(t *testing.T) {
	_, mux := setup(t)
	body := `{"store":"nonexistent","backup_type":"vm","backup_id":"100","backup_time":"2026-01-01T00:00:00Z"}`
	req := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUploadChunkValid(t *testing.T) {
	_, mux := setup(t)
	sessionID := createSession(t, mux)

	data := []byte("hello chunk data")
	h := sha256.Sum256(data)
	digest := hex.EncodeToString(h[:])

	req := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/chunk", bytes.NewReader(data))
	req.Header.Set("X-Chunk-Digest", digest)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	respData := resp["data"].(map[string]interface{})
	if respData["duplicate"] != false {
		t.Fatal("first upload should not be duplicate")
	}

	// Upload same chunk again - should deduplicate
	req2 := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/chunk", bytes.NewReader(data))
	req2.Header.Set("X-Chunk-Digest", digest)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w2.Code, w2.Body.String())
	}
	var resp2 map[string]interface{}
	json.NewDecoder(w2.Body).Decode(&resp2)
	respData2 := resp2["data"].(map[string]interface{})
	if respData2["duplicate"] != true {
		t.Fatal("second upload of same chunk should be duplicate")
	}
}

func TestUploadChunkBadDigest(t *testing.T) {
	_, mux := setup(t)
	sessionID := createSession(t, mux)

	data := []byte("hello chunk data")
	wrongDigest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	req := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/chunk", bytes.NewReader(data))
	req.Header.Set("X-Chunk-Digest", wrongDigest)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUploadBlobValid(t *testing.T) {
	_, mux := setup(t)
	sessionID := createSession(t, mux)

	data := []byte("blob content here")
	req := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/blob?filename=drive-scsi0.blob", bytes.NewReader(data))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	respData := resp["data"].(map[string]interface{})
	if respData["filename"] != "drive-scsi0.blob" {
		t.Fatalf("expected filename drive-scsi0.blob, got %v", respData["filename"])
	}
}

func TestUploadBlobPathTraversal(t *testing.T) {
	_, mux := setup(t)
	sessionID := createSession(t, mux)

	data := []byte("evil")
	req := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/blob?filename=../../../etc/passwd.blob", bytes.NewReader(data))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUploadFixedIndex(t *testing.T) {
	_, mux := setup(t)
	sessionID := createSession(t, mux)

	data := []byte("fidx content")
	req := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/fixed-index?filename=drive-scsi0.img.fidx", bytes.NewReader(data))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestFinishWritesManifest(t *testing.T) {
	_, mux := setup(t)
	sessionID := createSession(t, mux)

	// Upload a blob so the manifest has files
	data := []byte("some backup data")
	req := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/blob?filename=data.blob", bytes.NewReader(data))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("blob upload failed: %d", w.Code)
	}

	// Finish
	req2 := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/finish", nil)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w2.Code, w2.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w2.Body).Decode(&resp)
	if resp["success"] != true {
		t.Fatalf("expected success=true, got %v", resp["success"])
	}
	manifest := resp["data"].(map[string]interface{})
	if manifest["backup_type"] != "vm" {
		t.Fatalf("expected backup_type=vm, got %v", manifest["backup_type"])
	}
}

func TestCancelSession(t *testing.T) {
	_, mux := setup(t)
	sessionID := createSession(t, mux)

	req := httptest.NewRequest(http.MethodDelete, "/api/backup/"+sessionID, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Session should no longer exist
	req2 := httptest.NewRequest(http.MethodPost, "/api/backup/"+sessionID+"/finish", nil)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)
	if w2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after cancel, got %d", w2.Code)
	}
}

func TestUnknownSessionReturns404(t *testing.T) {
	_, mux := setup(t)
	req := httptest.NewRequest(http.MethodPost, "/api/backup/nonexistent-session-id/chunk", nil)
	req.Header.Set("X-Chunk-Digest", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

