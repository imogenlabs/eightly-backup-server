package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

// adminCtx injects an admin user, emulating the auth middleware.
func adminCtx(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	})
}

// userCtx injects a specific non-admin user.
func userCtx(next http.Handler, userID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: userID, Role: "user"}))
	})
}

func setup(t *testing.T) (*Handler, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("test-store", dir))
	sessions := session.NewSessionManager(mgr)
	t.Cleanup(sessions.Close)
	h := NewHandler(sessions, mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return h, adminCtx(mux)
}

// SA-002: a non-owner cannot create a backup session against another tenant's
// datastore.
func TestBackup_CrossTenantSessionDenied(t *testing.T) {
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.Config{Name: "alicestore", Path: dir, Owner: "alice"})
	sessions := session.NewSessionManager(mgr)
	h := NewHandler(sessions, mgr)
	innerMux := http.NewServeMux()
	h.RegisterRoutes(innerMux)

	body := `{"store":"alicestore","backup_type":"vm","backup_id":"100","backup_time":"2026-01-01T00:00:00Z"}`

	// Non-owner is denied (404).
	req := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	userCtx(innerMux, "mallory").ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("non-owner backup session must be 404, got %d", rec.Code)
	}

	// Owner is allowed.
	req2 := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewBufferString(body))
	rec2 := httptest.NewRecorder()
	userCtx(innerMux, "alice").ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("owner backup session must be 200, got %d %s", rec2.Code, rec2.Body.String())
	}
}

func createSession(t *testing.T, mux http.Handler) string {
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

	// SA-002: an unknown datastore is indistinguishable from one the caller does
	// not own — both return 404 so existence is never disclosed.
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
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

func uploadChunk(t *testing.T, mux http.Handler, sid, digest, mode string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/chunk", bytes.NewReader(body))
	req.Header.Set("X-Chunk-Digest", digest)
	if mode != "" {
		req.Header.Set("X-Chunk-Mode", mode)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

func TestUploadChunkCompressedMode(t *testing.T) {
	_, mux := setup(t)
	sid := createSession(t, mux)

	plain := []byte("compressed mode payload, repeated repeated repeated")
	h := sha256.Sum256(plain)
	digest := hex.EncodeToString(h[:])
	comp, err := chunkfmt.CompressChunk(plain)
	if err != nil {
		t.Fatal(err)
	}

	if w := uploadChunk(t, mux, sid, digest, "compressed", comp); w.Code != http.StatusOK {
		t.Fatalf("good compressed upload: want 200 got %d: %s", w.Code, w.Body.String())
	}
	// Wrong digest for the same compressed body must be rejected after decompress+verify.
	wrong := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if w := uploadChunk(t, mux, sid, wrong, "compressed", comp); w.Code != http.StatusBadRequest {
		t.Fatalf("bad-digest compressed upload: want 400 got %d", w.Code)
	}
	// Garbage that is not valid zstd must be rejected, not stored blind. Use a
	// fresh digest so dedup doesn't short-circuit before the decompress check.
	fresh := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"[:64]
	if w := uploadChunk(t, mux, sid, fresh, "compressed", []byte("not zstd")); w.Code != http.StatusBadRequest {
		t.Fatalf("corrupt compressed upload: want 400 got %d", w.Code)
	}
}

func TestUploadChunkUnverifiedModesRejected(t *testing.T) {
	_, mux := setup(t)
	sid := createSession(t, mux)

	// The pre-encryption "encrypted" and "raw" upload modes stored client bytes
	// blind under a client-chosen digest — the SA-005 dedup-poisoning vector.
	// They are now rejected; the server encrypts server-side from verified
	// plaintext instead.
	cipher := []byte("ciphertext-bytes-the-server-cannot-read")
	digest := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	if w := uploadChunk(t, mux, sid, digest, "encrypted", cipher); w.Code != http.StatusBadRequest {
		t.Fatalf("encrypted mode should be rejected: want 400 got %d: %s", w.Code, w.Body.String())
	}
	rawDigest := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if w := uploadChunk(t, mux, sid, rawDigest, "raw", cipher); w.Code != http.StatusBadRequest {
		t.Fatalf("raw mode should be rejected: want 400 got %d: %s", w.Code, w.Body.String())
	}
}

func TestUploadChunkPlainModeEncryptsAtRest(t *testing.T) {
	h, mux := setup(t)
	sid := createSession(t, mux)

	plain := []byte("PLAINTEXT-CANARY default ingest payload PLAINTEXT-CANARY")
	sum := sha256.Sum256(plain)
	digest := hex.EncodeToString(sum[:])
	if w := uploadChunk(t, mux, sid, digest, "", plain); w.Code != http.StatusOK {
		t.Fatalf("plain upload: want 200 got %d: %s", w.Code, w.Body.String())
	}

	// On-disk bytes must not contain the plaintext (SA-004).
	cfg := h.stores.Get("test-store")
	if cfg == nil {
		t.Fatal("test datastore not found")
	}
	onDisk, err := os.ReadFile(filepath.Join(cfg.Path, ".chunks", digest[:4], digest))
	if err != nil {
		t.Fatalf("read on-disk chunk: %v", err)
	}
	if bytes.Contains(onDisk, []byte("PLAINTEXT-CANARY")) {
		t.Fatal("on-disk chunk leaks plaintext — not encrypted at rest (SA-004)")
	}

	// A digest that does not match the plaintext is rejected (SA-005).
	wrong := "1111111111111111111111111111111111111111111111111111111111111111"
	if w := uploadChunk(t, mux, sid, wrong, "", plain); w.Code != http.StatusBadRequest {
		t.Fatalf("digest-mismatch plain upload: want 400 got %d", w.Code)
	}
}

func TestUploadChunkUnknownModeRejected(t *testing.T) {
	_, mux := setup(t)
	sid := createSession(t, mux)
	digest := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"[:64]
	if w := uploadChunk(t, mux, sid, digest, "bogus", []byte("x")); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown mode: want 400 got %d", w.Code)
	}
}

// EBS-202: a second session for a finished snapshot, or for one that is still
// uploading, is refused with 409 and the finished backup is untouched.
func TestCreateSession_ConflictOnExistingSnapshot(t *testing.T) {
	_, handler := setup(t)
	body := `{"store":"test-store","backup_type":"vm","backup_id":"100","backup_time":"2026-01-01T10:00:00Z"}`
	post := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	first := post("/api/backup")
	if first.Code != http.StatusOK {
		t.Fatalf("first create: %d %s", first.Code, first.Body)
	}
	if rec := post("/api/backup"); rec.Code != http.StatusConflict {
		t.Fatalf("concurrent create: want 409, got %d", rec.Code)
	}

	var env struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	json.Unmarshal(first.Body.Bytes(), &env)
	fin := httptest.NewRecorder()
	handler.ServeHTTP(fin, httptest.NewRequest(http.MethodPost, "/api/backup/"+env.Data.ID+"/finish", nil))
	if fin.Code != http.StatusOK {
		t.Fatalf("finish: %d %s", fin.Code, fin.Body)
	}
	if rec := post("/api/backup"); rec.Code != http.StatusConflict {
		t.Fatalf("create after finish: want 409, got %d", rec.Code)
	}
}
