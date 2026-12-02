package reader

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

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

// adminCtx wraps a handler to inject an admin user into the request context,
// emulating what the auth middleware does in production. Reader/datastore
// ownership checks rely on a user being present.
func adminCtx(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	})
}

func setup(t *testing.T) (http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("mystore", dir))
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return adminCtx(mux), dir
}

func TestDownloadChunkFound(t *testing.T) {
	mux, dir := setup(t)

	// Put a chunk in the chunk store the way the server does: encrypted at rest
	// with the datastore key. The reader's default (non-raw) path decrypts it.
	cs, err := bkp.NewEncryptedChunkStore(dir)
	if err != nil {
		t.Fatal(err)
	}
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

// userCtx injects a specific non-admin user into the request context.
func userCtx(next http.Handler, userID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: userID, Role: "user"}))
	})
}

// SA-002: a non-owner reading another tenant's datastore must get 404, not 200.
func TestReader_CrossTenantReadDenied(t *testing.T) {
	dir := t.TempDir()
	// Datastore owned by "alice"; "mallory" is a different non-admin user.
	mgr := ds.NewTestManager(ds.Config{Name: "victimstore", Path: dir, Owner: "alice"})
	h := NewHandler(mgr)
	innerMux := http.NewServeMux()
	h.RegisterRoutes(innerMux)

	// Plant a chunk alice owns. The reader opens chunks through the encrypted
	// store (decrypt-on-read), so it must be sealed with the datastore key — a
	// plaintext NewChunkStore write would not be decryptable on read.
	cs, err := bkp.NewEncryptedChunkStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs.Init()
	data := []byte("VICTIM-BACKUP-PLAINTEXT-SECRET")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if _, err := cs.PutChunk(digest, data); err != nil {
		t.Fatal(err)
	}

	path := "/api/reader/victimstore/chunk/" + digest

	// Owner can read.
	reqOwner := httptest.NewRequest(http.MethodGet, path, nil)
	recOwner := httptest.NewRecorder()
	userCtx(innerMux, "alice").ServeHTTP(recOwner, reqOwner)
	if recOwner.Code != http.StatusOK {
		t.Fatalf("owner should read own chunk: got %d", recOwner.Code)
	}

	// Non-owner must be denied with 404.
	reqMallory := httptest.NewRequest(http.MethodGet, path, nil)
	recMallory := httptest.NewRecorder()
	userCtx(innerMux, "mallory").ServeHTTP(recMallory, reqMallory)
	if recMallory.Code != http.StatusNotFound {
		t.Fatalf("non-owner must get 404, got %d body=%s", recMallory.Code, recMallory.Body.String())
	}
	if recMallory.Body.String() == "VICTIM-BACKUP-PLAINTEXT-SECRET" {
		t.Fatal("cross-tenant secret leaked")
	}

	// Admin may read everything.
	reqAdmin := httptest.NewRequest(http.MethodGet, path, nil)
	recAdmin := httptest.NewRecorder()
	adminCtx(innerMux).ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("admin should read any chunk: got %d", recAdmin.Code)
	}
}

// SA-006: the reader fails closed on a manifest whose HMAC does not verify.
func TestReadManifest_RejectsTampered(t *testing.T) {
	mux, dir := setup(t)

	snapDir := filepath.Join(dir, "vm", "100", "2026-01-01T00:00:00Z")
	if err := os.MkdirAll(snapDir, 0755); err != nil {
		t.Fatal(err)
	}

	mk, err := chunkfmt.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{
		BackupType: "vm", BackupID: "100", Encrypted: true,
		Files: []chunkfmt.ManifestFile{{Filename: "disk.fidx", Size: 3, CSum: "abc"}},
	}
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	// A valid signed manifest is served.
	req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/2026-01-01T00:00:00Z", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("valid signed manifest: want 200 got %d: %s", w.Code, w.Body.String())
	}

	// Tamper the persisted manifest body while keeping the old signature.
	raw, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(raw, []byte("disk.fidx"), []byte("evil.fidx"), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("tamper substitution did not apply")
	}
	if err := os.WriteFile(filepath.Join(snapDir, "index.json"), tampered, 0644); err != nil {
		t.Fatal(err)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/2026-01-01T00:00:00Z", nil)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)
	if w2.Code != http.StatusConflict {
		t.Fatalf("tampered manifest: want 409 got %d: %s", w2.Code, w2.Body.String())
	}
}

// EBS-126 (RR-06): an UNSIGNED legacy manifest is served when strict mode is OFF
// (default) but rejected once require_signed_manifests is ON. This is the read
// surface the flag protects.
func TestReadManifest_StrictModeRejectsUnsigned(t *testing.T) {
	mux, dir := setup(t)

	snapDir := filepath.Join(dir, "vm", "100", "2026-02-02T00:00:00Z")
	if err := os.MkdirAll(snapDir, 0755); err != nil {
		t.Fatal(err)
	}
	// An unsigned manifest (no Signature field) — the legacy / stripped case.
	m := &chunkfmt.Manifest{
		BackupType: "vm", BackupID: "100",
		Files: []chunkfmt.ManifestFile{{Filename: "disk.fidx", Size: 3, CSum: "abc"}},
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	url := "/api/reader/mystore/vm/100/2026-02-02T00:00:00Z"

	// Strict OFF (default): the unsigned manifest is served — backward compatible.
	chunkfmt.SetRequireSignedManifests(false)
	t.Cleanup(func() { chunkfmt.SetRequireSignedManifests(false) })
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("strict OFF: unsigned manifest should be served, got %d: %s", w.Code, w.Body.String())
	}

	// Strict ON: the unsigned manifest is now rejected (the RR-06 gap is closed).
	chunkfmt.SetRequireSignedManifests(true)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, url, nil))
	if w2.Code != http.StatusConflict {
		t.Fatalf("strict ON: unsigned manifest should be rejected (409), got %d: %s", w2.Code, w2.Body.String())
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

func TestValidSegment(t *testing.T) {
	ok := []string{"vm", "100", "2026-01-01T00:00:00Z", "lxc_data", "a.b", "ns:1"}
	for _, s := range ok {
		if !validSegment(s) {
			t.Errorf("validSegment(%q) = false, want true", s)
		}
	}
	bad := []string{"", ".", "..", "a/b", "..\\b", "vm/../etc", "with space", "tab\t", "null\x00byte"}
	for _, s := range bad {
		if validSegment(s) {
			t.Errorf("validSegment(%q) = true, want false", s)
		}
	}
}

func TestWithinRoot(t *testing.T) {
	root := "/data/store"
	if !withinRoot(root, filepath.Join(root, "vm", "100", "ts")) {
		t.Error("expected child path to be within root")
	}
	if withinRoot(root, "/etc/passwd") {
		t.Error("expected sibling path to be rejected")
	}
	if withinRoot(root, filepath.Join(root, "..", "other")) {
		t.Error("expected ../ escape to be rejected")
	}
}

// Even though net/http cleans the request line, a crafted segment that survives
// to the handler must be rejected by the explicit allow-list (defense-in-depth).
func TestRejectsTraversalSegment(t *testing.T) {
	mux, _ := setup(t)

	// %2e%2e%2f decodes to "../" only after our split, exercising the segment
	// validator rather than net/http's path cleaning.
	req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/..%2f..%2fetc", nil)
	req.URL.RawPath = "/api/reader/mystore/vm/100/..%2f..%2fetc"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal segment, got %d: %s", w.Code, w.Body.String())
	}
}

// A chunk that is on disk but damaged is not "not found": the agent printed
// "404 chunk not found" for a chunk with one flipped byte, which sends the owner
// looking for something missing instead of running Verify.
func TestDownloadChunkDamagedSaysDamaged(t *testing.T) {
	mux, dir := setup(t)
	cs, err := bkp.NewEncryptedChunkStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs.Init()
	data := bytes.Repeat([]byte("payload "), 512)
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if _, err := cs.PutChunk(digest, data); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".chunks", digest[:4], digest)
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stored[len(stored)/2] ^= 0xff
	if err := os.WriteFile(path, stored, 0o600); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/reader/mystore/chunk/"+digest, nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for a damaged chunk, got %d: %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("damaged")) || !bytes.Contains(w.Body.Bytes(), []byte("Verify")) {
		t.Fatalf("the message must say the chunk is damaged and point to Verify: %s", w.Body.String())
	}
}

// A malformed digest is a bad request, not damaged data.
func TestDownloadChunkMalformedDigestIsBadRequest(t *testing.T) {
	mux, _ := setup(t)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/reader/mystore/chunk/not-a-digest", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

// A chunk file holding another chunk's valid bytes opens cleanly but is the
// wrong data; it must be refused as damaged, not served.
func TestDownloadChunkWrongContentsIsDamaged(t *testing.T) {
	mux, dir := setup(t)
	cs, err := bkp.NewEncryptedChunkStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs.Init()
	a, b := []byte("chunk a contents"), []byte("chunk b contents")
	da, db := sha256.Sum256(a), sha256.Sum256(b)
	ha, hb := hex.EncodeToString(da[:]), hex.EncodeToString(db[:])
	cs.PutChunk(ha, a)
	cs.PutChunk(hb, b)
	// Put b's stored bytes in a's place.
	stored, err := os.ReadFile(filepath.Join(dir, ".chunks", hb[:4], hb))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".chunks", ha[:4], ha), stored, 0o600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/reader/mystore/chunk/"+ha, nil))
	if w.Code != http.StatusInternalServerError || !bytes.Contains(w.Body.Bytes(), []byte("damaged")) {
		t.Fatalf("expected 500 damaged, got %d: %s", w.Code, w.Body.String())
	}
}
