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
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

// adminCtx wraps a handler to inject an admin user into the request context,
// emulating the auth middleware so ownership checks have a user to evaluate.
func adminCtx(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	})
}

type apiResp struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) apiResp {
	t.Helper()
	var resp apiResp
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

func setup(t *testing.T) (*Handler, http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	cfgDir := t.TempDir()
	configFile := filepath.Join(dir, "datastores.json")
	dsMgr := ds.NewTestManagerWithPath(configFile)
	cfgMgr := cfg.NewTestManager(cfgDir)
	h := NewHandler(dsMgr, cfgMgr, nil)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return h, adminCtx(mux), dir
}

func setupWithStore(t *testing.T, storeName, storePath string) (*Handler, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	cfgDir := t.TempDir()
	configFile := filepath.Join(dir, "datastores.json")
	c := ds.TestConfig(storeName, storePath)
	dsMgr := ds.NewTestManagerWithPath(configFile, c)
	cfgMgr := cfg.NewTestManager(cfgDir)
	h := NewHandler(dsMgr, cfgMgr, nil)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return h, adminCtx(mux)
}

func TestDatastores_EmptyList(t *testing.T) {
	_, mux, _ := setup(t)
	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatal("expected success=true")
	}
	var list []ds.Config
	json.Unmarshal(resp.Data, &list)
	if len(list) != 0 {
		t.Fatalf("expected empty list, got %d", len(list))
	}
}

func TestDatastores_Create(t *testing.T) {
	_, mux, dir := setup(t)
	dsPath := filepath.Join(dir, "newstore")

	body, _ := json.Marshal(map[string]string{
		"name":    "backups",
		"path":    dsPath,
		"comment": "test store",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatalf("expected success: %s", resp.Error)
	}

	// Verify the directory was created
	if _, err := os.Stat(dsPath); os.IsNotExist(err) {
		t.Fatal("expected datastore directory to be created")
	}
}

// TestDatastores_CreateMkdirError_NoPathDisclosure is the EBS-127 regression
// gate: when os.MkdirAll fails (here because the requested path's parent is a
// regular file, not a directory), the client must get a sanitized 500 whose
// body contains neither the absolute server path nor the raw OS error text.
// The real, path-bearing error is logged server-side instead.
//
// SABOTAGE CHECK: revert store.go's MkdirAll branch to
//
//	return nil, fmt.Errorf("cannot create directory %s: %w", path, err)
//
// and this test goes RED (the response then contains the temp path + "not a
// directory"). Green only on the sanitized fix.
func TestDatastores_CreateMkdirError_NoPathDisclosure(t *testing.T) {
	_, mux, dir := setup(t)

	// Make a regular file, then ask to create a datastore *inside* it. MkdirAll
	// can't create a child of a file → ENOTDIR, surfacing the path in the raw error.
	fileBlock := filepath.Join(dir, "iam-a-file")
	if err := os.WriteFile(fileBlock, []byte("x"), 0600); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	badPath := filepath.Join(fileBlock, "child", "store")

	body, _ := json.Marshal(map[string]string{"name": "leaky", "path": badPath})
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on mkdir failure, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if resp.Success {
		t.Fatal("expected success=false")
	}
	bodyStr := rec.Body.String()
	// The disclosure assertions: no server path, no raw OS error fragments.
	for _, leak := range []string{badPath, fileBlock, dir, "not a directory", "mkdir", "ENOTDIR", "/tmp", "/var"} {
		if leak != "" && strings.Contains(bodyStr, leak) {
			t.Fatalf("response leaked server detail %q: %s", leak, bodyStr)
		}
	}
	if resp.Error != ds.ErrCreateDir.Error() {
		t.Fatalf("expected sanitized error %q, got %q", ds.ErrCreateDir.Error(), resp.Error)
	}
}

func TestDatastores_GetByName(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store1")
	os.MkdirAll(storePath, 0755)
	_, mux := setupWithStore(t, "store1", storePath)

	req := httptest.NewRequest(http.MethodGet, "/api/datastores/store1", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatal("expected success=true")
	}
	var c ds.Config
	json.Unmarshal(resp.Data, &c)
	if c.Name != "store1" {
		t.Fatalf("expected store1, got %s", c.Name)
	}
}

func TestDatastores_Delete(t *testing.T) {
	_, mux, dir := setup(t)
	dsPath := filepath.Join(dir, "todel")

	body, _ := json.Marshal(map[string]string{"name": "todel", "path": dsPath})
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/datastores/todel", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d: %s", rec.Code, rec.Body.String())
	}

	// Verify gone from list
	req = httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp := decode(t, rec)
	var list []ds.Config
	json.Unmarshal(resp.Data, &list)
	if len(list) != 0 {
		t.Fatalf("expected 0 after delete, got %d", len(list))
	}
}

func TestDatastores_Status(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "statusstore")
	os.MkdirAll(storePath, 0755)
	_, mux := setupWithStore(t, "statusstore", storePath)

	req := httptest.NewRequest(http.MethodGet, "/api/datastores/statusstore/status", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatalf("expected success: %s", resp.Error)
	}
	var status ds.Status
	json.Unmarshal(resp.Data, &status)
	if status.Total == 0 {
		t.Fatal("expected non-zero total filesystem size")
	}
}

func TestDatastores_Content_Empty(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "contentstore")
	os.MkdirAll(storePath, 0755)
	_, mux := setupWithStore(t, "contentstore", storePath)

	req := httptest.NewRequest(http.MethodGet, "/api/datastores/contentstore/content", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatalf("expected success: %s", resp.Error)
	}
	var groups []ds.BackupGroup
	json.Unmarshal(resp.Data, &groups)
	if len(groups) != 0 {
		t.Fatalf("expected empty content, got %d groups", len(groups))
	}
}

func TestDatastores_GC(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "gcstore")
	os.MkdirAll(storePath, 0755)
	// Create .chunks directory so IsInitialized returns true
	os.MkdirAll(filepath.Join(storePath, ".chunks"), 0755)
	_, mux := setupWithStore(t, "gcstore", storePath)

	req := httptest.NewRequest(http.MethodPost, "/api/datastores/gcstore/gc", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatalf("expected success: %s", resp.Error)
	}
}

func TestDatastores_Verify(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "verifystore")
	os.MkdirAll(storePath, 0755)
	os.MkdirAll(filepath.Join(storePath, ".chunks"), 0755)
	_, mux := setupWithStore(t, "verifystore", storePath)

	req := httptest.NewRequest(http.MethodPost, "/api/datastores/verifystore/verify", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatalf("expected success: %s", resp.Error)
	}
}

func TestDatastores_Options_GetAndPut(t *testing.T) {
	_, mux, dir := setup(t)
	dsPath := filepath.Join(dir, "optstore")

	body, _ := json.Marshal(map[string]string{"name": "optstore", "path": dsPath, "comment": "initial"})
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d: %s", rec.Code, rec.Body.String())
	}

	// GET options
	req = httptest.NewRequest(http.MethodGet, "/api/datastores/optstore/options", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get options failed: %d", rec.Code)
	}
	resp := decode(t, rec)
	var c ds.Config
	json.Unmarshal(resp.Data, &c)
	if c.Comment != "initial" {
		t.Fatalf("expected comment 'initial', got '%s'", c.Comment)
	}

	// PUT update comment
	updateBody, _ := json.Marshal(map[string]string{"comment": "updated"})
	req = httptest.NewRequest(http.MethodPut, "/api/datastores/optstore/options", bytes.NewReader(updateBody))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put options failed: %d: %s", rec.Code, rec.Body.String())
	}
	resp = decode(t, rec)
	json.Unmarshal(resp.Data, &c)
	if c.Comment != "updated" {
		t.Fatalf("expected comment 'updated', got '%s'", c.Comment)
	}
}

func TestDatastores_NotFound(t *testing.T) {
	_, mux, _ := setup(t)

	paths := []string{
		"/api/datastores/nonexistent",
		"/api/datastores/nonexistent/status",
		"/api/datastores/nonexistent/content",
		"/api/datastores/nonexistent/options",
		"/api/datastores/nonexistent/permissions",
	}

	for _, path := range paths {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", path, rec.Code)
		}
	}

	// POST endpoints that require existing datastore
	postPaths := []string{
		"/api/datastores/nonexistent/gc",
		"/api/datastores/nonexistent/verify",
	}
	for _, path := range postPaths {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", path, rec.Code)
		}
	}
}

func TestDatastores_PruneGC_CRUD(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "jobstore")
	os.MkdirAll(storePath, 0755)

	// Create the job files in a writable location. The handler uses
	// NewJobManager which reads from /var/lib/eightly-backup/<name>-prune-gc.json.
	// We need to create the datastore with a name that maps to writable paths.
	// Since NewJobManager uses hardcoded paths, we write the files there if possible,
	// or skip this test when not writable.
	jobDir := "/var/lib/eightly-backup/"
	if _, err := os.Stat(jobDir); os.IsNotExist(err) {
		// Try to create it for testing
		if err := os.MkdirAll(jobDir, 0755); err != nil {
			t.Skip("cannot create /var/lib/eightly-backup/ for job tests (need root)")
		}
	}
	// Use a unique name to avoid collision
	dsName := "testjobds"
	jobFile := filepath.Join(jobDir, dsName+"-prune-gc.json")
	// Clean up after test
	t.Cleanup(func() {
		os.Remove(jobFile)
		os.Remove(jobFile + ".bak")
		os.Remove(jobFile + ".tmp")
		os.Remove(filepath.Join(jobDir, dsName+"-sync-jobs.json"))
		os.Remove(filepath.Join(jobDir, dsName+"-sync-jobs.json.bak"))
		os.Remove(filepath.Join(jobDir, dsName+"-sync-jobs.json.tmp"))
		os.Remove(filepath.Join(jobDir, dsName+"-verify-jobs.json"))
		os.Remove(filepath.Join(jobDir, dsName+"-verify-jobs.json.bak"))
		os.Remove(filepath.Join(jobDir, dsName+"-verify-jobs.json.tmp"))
	})

	cfgDir := t.TempDir()
	configFile := filepath.Join(dir, "datastores.json")
	c := ds.TestConfig(dsName, storePath)
	dsMgr := ds.NewTestManagerWithPath(configFile, c)
	cfgMgr := cfg.NewTestManager(cfgDir)
	h := NewHandler(dsMgr, cfgMgr, nil)
	innerMux := http.NewServeMux()
	h.RegisterRoutes(innerMux)
	mux := adminCtx(innerMux)

	// GET empty list
	req := httptest.NewRequest(http.MethodGet, "/api/datastores/"+dsName+"/prune-gc", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatalf("expected success: %s", resp.Error)
	}

	// POST create job
	jobBody, _ := json.Marshal(map[string]interface{}{
		"name": "daily-prune",
		// "daily", not a cron string: EBS does not parse cron, and the API now
		// rejects anything outside ds.Schedules rather than silently running it
		// daily anyway (EBS-150). This test previously asserted that bug.
		"schedule":   "daily",
		"keep_last":  3,
		"keep_daily": 7,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/datastores/"+dsName+"/prune-gc", bytes.NewReader(jobBody))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create job failed: %d: %s", rec.Code, rec.Body.String())
	}

	// GET list should have 1
	req = httptest.NewRequest(http.MethodGet, "/api/datastores/"+dsName+"/prune-gc", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp = decode(t, rec)
	var jobs []ds.PruneGCJob
	json.Unmarshal(resp.Data, &jobs)
	if len(jobs) != 1 {
		t.Fatalf("expected 1 job, got %d", len(jobs))
	}
	if jobs[0].Name != "daily-prune" {
		t.Fatalf("expected daily-prune, got %s", jobs[0].Name)
	}

	// DELETE
	req = httptest.NewRequest(http.MethodDelete, "/api/datastores/"+dsName+"/prune-gc/daily-prune", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete job failed: %d: %s", rec.Code, rec.Body.String())
	}

	// Verify empty
	req = httptest.NewRequest(http.MethodGet, "/api/datastores/"+dsName+"/prune-gc", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp = decode(t, rec)
	json.Unmarshal(resp.Data, &jobs)
	if len(jobs) != 0 {
		t.Fatalf("expected 0 after delete, got %d", len(jobs))
	}
}

// userCtx injects a specific non-admin user into the request context.
func userCtx(next http.Handler, userID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: userID, Role: "user"}))
	})
}

// SA-002: list is filtered to owned datastores; a non-owner cannot read another
// tenant's datastore item.
func TestDatastores_OwnershipIsolation(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "s")
	os.MkdirAll(storePath, 0755)
	cfgDir := t.TempDir()
	configFile := filepath.Join(dir, "datastores.json")
	c := ds.Config{Name: "alicestore", Path: storePath, Owner: "alice"}
	dsMgr := ds.NewTestManagerWithPath(configFile, c)
	cfgMgr := cfg.NewTestManager(cfgDir)
	h := NewHandler(dsMgr, cfgMgr, nil)
	innerMux := http.NewServeMux()
	h.RegisterRoutes(innerMux)

	// Owner sees the store in the list and can GET it.
	reqList := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	recList := httptest.NewRecorder()
	userCtx(innerMux, "alice").ServeHTTP(recList, reqList)
	var list []ds.Config
	json.Unmarshal(decode(t, recList).Data, &list)
	if len(list) != 1 {
		t.Fatalf("owner should see 1 store, got %d", len(list))
	}

	// Non-owner sees an empty list and gets 404 on the item.
	reqList2 := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	recList2 := httptest.NewRecorder()
	userCtx(innerMux, "mallory").ServeHTTP(recList2, reqList2)
	var list2 []ds.Config
	json.Unmarshal(decode(t, recList2).Data, &list2)
	if len(list2) != 0 {
		t.Fatalf("non-owner should see 0 stores, got %d", len(list2))
	}

	reqItem := httptest.NewRequest(http.MethodGet, "/api/datastores/alicestore", nil)
	recItem := httptest.NewRecorder()
	userCtx(innerMux, "mallory").ServeHTTP(recItem, reqItem)
	if recItem.Code != http.StatusNotFound {
		t.Fatalf("non-owner GET item must be 404, got %d", recItem.Code)
	}

	// Owner GET item works.
	reqItem2 := httptest.NewRequest(http.MethodGet, "/api/datastores/alicestore", nil)
	recItem2 := httptest.NewRecorder()
	userCtx(innerMux, "alice").ServeHTTP(recItem2, reqItem2)
	if recItem2.Code != http.StatusOK {
		t.Fatalf("owner GET item must be 200, got %d", recItem2.Code)
	}
}

// SA-002: Create stamps the creating user as Owner.
func TestDatastores_CreateStampsOwner(t *testing.T) {
	dir := t.TempDir()
	cfgDir := t.TempDir()
	configFile := filepath.Join(dir, "datastores.json")
	dsMgr := ds.NewTestManagerWithPath(configFile)
	cfgMgr := cfg.NewTestManager(cfgDir)
	h := NewHandler(dsMgr, cfgMgr, nil)
	innerMux := http.NewServeMux()
	h.RegisterRoutes(innerMux)

	body, _ := json.Marshal(map[string]string{"name": "owned", "path": filepath.Join(dir, "owned")})
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	// Create via an admin whose ID we can assert as owner.
	http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		innerMux.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "creator-1", Role: "admin"}))
	}).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d %s", rec.Code, rec.Body.String())
	}
	got := dsMgr.Get("owned")
	if got == nil || got.Owner != "creator-1" {
		t.Fatalf("expected Owner=creator-1, got %+v", got)
	}
}

func TestDatastores_UnknownResource(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "unkstore")
	os.MkdirAll(storePath, 0755)
	_, mux := setupWithStore(t, "unkstore", storePath)

	req := httptest.NewRequest(http.MethodGet, "/api/datastores/unkstore/bogus", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

// EBS-109 (cross-tenant IDOR): every datastore sub-resource read must enforce
// per-owner access via authorizedGet, returning 404 (not 403) for a non-owner so
// existence isn't leaked. Before the fix, handleSyncJobs/handleVerifyJobs/
// handlePruneGC/handleTasks used an existence-only mgr.Get and leaked another
// tenant's job config. This table asserts the non-owner is 404 on every read
// sub-route while the owner is not-404 (so a route that 404s for everyone can't
// pass the test trivially).
func TestDatastores_SubResource_OwnershipIsolation(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "s")
	if err := os.MkdirAll(storePath, 0755); err != nil {
		t.Fatal(err)
	}
	cfgDir := t.TempDir()
	configFile := filepath.Join(dir, "datastores.json")
	c := ds.Config{Name: "alicestore", Path: storePath, Owner: "alice"}
	dsMgr := ds.NewTestManagerWithPath(configFile, c)
	cfgMgr := cfg.NewTestManager(cfgDir)
	h := NewHandler(dsMgr, cfgMgr, nil)
	innerMux := http.NewServeMux()
	h.RegisterRoutes(innerMux)

	// Every read sub-route reachable through handleRouter that hangs off a
	// datastore the caller does not own.
	subRoutes := []string{
		"/api/datastores/alicestore/sync-jobs",
		"/api/datastores/alicestore/verify-jobs",
		"/api/datastores/alicestore/prune-gc",
		"/api/datastores/alicestore/tasks",
	}

	for _, route := range subRoutes {
		t.Run("nonowner_"+route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, route, nil)
			rec := httptest.NewRecorder()
			userCtx(innerMux, "mallory").ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("non-owner read of %s must be 404 (no existence oracle), got %d: %s",
					route, rec.Code, rec.Body.String())
			}
		})

		t.Run("owner_"+route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, route, nil)
			rec := httptest.NewRecorder()
			userCtx(innerMux, "alice").ServeHTTP(rec, req)
			if rec.Code == http.StatusNotFound {
				t.Fatalf("owner read of %s must NOT be 404 (route must actually serve owners), got 404: %s",
					route, rec.Body.String())
			}
		})
	}

	// The sync-jobs run trigger shares the same guard at the top of
	// handleSyncJobs (it runs before the /run branch dispatches), so a non-owner
	// must be 404 there too — never reaching the sync engine.
	t.Run("nonowner_sync_run", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/datastores/alicestore/sync-jobs/somejob/run", nil)
		rec := httptest.NewRecorder()
		userCtx(innerMux, "mallory").ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-owner sync-job run must be 404 before reaching the engine, got %d: %s",
				rec.Code, rec.Body.String())
		}
	})
}

// EBS-148. Comment was a plain string, so a body that only set removable
// decoded Comment as "" and UpdateComment silently blanked it. A user toggling
// the removable-disk switch lost their comment with no indication.
//
// SABOTAGE: change Comment back to `string` in handleOptions -> RED.
func TestDatastores_OptionsPut_RemovableOnlyKeepsComment(t *testing.T) {
	_, mux, dir := setup(t)

	body, _ := json.Marshal(map[string]string{
		"name": "keepcomment", "path": filepath.Join(dir, "keepcomment"), "comment": "important note",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d: %s", rec.Code, rec.Body.String())
	}

	// Toggle removable ONLY. The comment must survive.
	upd, _ := json.Marshal(map[string]bool{"removable": true})
	req = httptest.NewRequest(http.MethodPut, "/api/datastores/keepcomment/options", bytes.NewReader(upd))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put options failed: %d: %s", rec.Code, rec.Body.String())
	}

	var c ds.Config
	json.Unmarshal(decode(t, rec).Data, &c)
	if c.Comment != "important note" {
		t.Fatalf("removable-only PUT blanked the comment: got %q, want %q", c.Comment, "important note")
	}
	if !c.Removable {
		t.Fatal("removable was not applied")
	}
}

// The mirror case: a comment-only PUT must not reset removable.
func TestDatastores_OptionsPut_CommentOnlyKeepsRemovable(t *testing.T) {
	_, mux, dir := setup(t)

	body, _ := json.Marshal(map[string]string{
		"name": "keepremovable", "path": filepath.Join(dir, "keepremovable"),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d: %s", rec.Code, rec.Body.String())
	}

	upd, _ := json.Marshal(map[string]bool{"removable": true})
	req = httptest.NewRequest(http.MethodPut, "/api/datastores/keepremovable/options", bytes.NewReader(upd))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set removable failed: %d", rec.Code)
	}

	upd2, _ := json.Marshal(map[string]string{"comment": "just the comment"})
	req = httptest.NewRequest(http.MethodPut, "/api/datastores/keepremovable/options", bytes.NewReader(upd2))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put comment failed: %d", rec.Code)
	}

	var c ds.Config
	json.Unmarshal(decode(t, rec).Data, &c)
	if !c.Removable {
		t.Fatal("comment-only PUT reset removable")
	}
	if c.Comment != "just the comment" {
		t.Fatalf("comment not applied: %q", c.Comment)
	}
}

// The Content tab names the datastore's owner. It said "root" for every group,
// an account that does not exist on this server.
func TestDatastores_Content_NamesTheOwner(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "owned")
	snap := filepath.Join(storePath, "host", "imac", "2026-12-01T21:09:57Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "index.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := ds.TestConfig("owned", storePath)
	c.Owner = "user-1"
	dsMgr := ds.NewTestManagerWithPath(filepath.Join(dir, "datastores.json"), c)
	h := NewHandler(dsMgr, cfg.NewTestManager(t.TempDir()), nil)
	h.SetOwnerNames(func(id string) string {
		if id == "user-1" {
			return "admin"
		}
		return ""
	})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	rec := httptest.NewRecorder()
	adminCtx(mux).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/datastores/owned/content", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var groups []ds.BackupGroup
	if err := json.Unmarshal(decode(t, rec).Data, &groups); err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].Owner != "admin" {
		t.Fatalf("groups = %+v, want one group owned by admin", groups)
	}
}

// Verify does not wait for the store lock: on a big datastore it runs for
// hours, and the cloud copy and cleanup must not wait behind it. It skips a
// backup pruned while it ran instead (see internal/backup).
func TestDatastores_VerifyDoesNotWaitForTheStoreLock(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "locked")
	os.MkdirAll(filepath.Join(storePath, ".chunks"), 0o755)
	_, mux := setupWithStore(t, "locked", storePath)

	unlock := bkp.LockStore(storePath)
	defer unlock()
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/datastores/locked/verify", nil))
		done <- rec.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("verify: %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("verify waited for the store lock")
	}
}

// The Content tab marks a group overdue on the same 24-hour rule as the
// stale-backup alert. The README promised a dashboard that shows what is
// overdue, and only the alert did.
func TestDatastores_Content_MarksOverdueGroups(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "overdue")
	finish := func(group string, at time.Time) {
		snap := filepath.Join(storePath, "host", group, at.UTC().Format(time.RFC3339))
		if err := os.MkdirAll(snap, 0o755); err != nil {
			t.Fatal(err)
		}
		idx := filepath.Join(snap, "index.json")
		if err := os.WriteFile(idx, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(idx, at, at); err != nil {
			t.Fatal(err)
		}
	}
	finish("stale", time.Now().Add(-48*time.Hour))
	finish("fresh", time.Now().Add(-time.Hour))
	_, mux := setupWithStore(t, "overdue", storePath)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/datastores/overdue/content", nil))
	var groups []ds.BackupGroup
	if err := json.Unmarshal(decode(t, rec).Data, &groups); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, g := range groups {
		got[g.BackupID] = g.Overdue
	}
	if !got["stale"] || got["fresh"] || len(got) != 2 {
		t.Fatalf("overdue = %v, want stale true and fresh false", got)
	}
}

// A manual prune waits for the store lock too, so it cannot delete a backup a
// verify is reading.
func TestDatastores_PruneWaitsForTheStoreLock(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "pruned")
	os.MkdirAll(filepath.Join(storePath, ".chunks"), 0o755)
	_, mux := setupWithStore(t, "pruned", storePath)

	unlock := bkp.LockStore(storePath)
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		body := strings.NewReader(`{"backup_type":"host","backup_id":"srv","keep_last":1,"dry_run":true}`)
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/datastores/pruned/prune", body))
		done <- rec.Code
	}()
	select {
	case code := <-done:
		unlock()
		t.Fatalf("prune finished (%d) while a verify held the store", code)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("prune did not run once the lock was released")
	}
}
