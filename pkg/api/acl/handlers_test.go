package acl

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
)

func setup(t *testing.T) *http.ServeMux {
	t.Helper()
	dir := t.TempDir()
	mgr := cfg.NewTestManager(dir)
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return mux
}

func TestTokensListEmpty(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/config/acl/tokens", nil)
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
	data := resp["data"].([]interface{})
	if len(data) != 0 {
		t.Fatalf("expected empty list, got %d items", len(data))
	}
}

func TestTokensCreate(t *testing.T) {
	mux := setup(t)

	body := `{"name":"ci-token","userid":"admin@local","expire":"2027-01-01","comment":"CI pipeline","enabled":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/acl/tokens", bytes.NewBufferString(body))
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
	if data["name"] != "ci-token" {
		t.Fatalf("expected name=ci-token, got %v", data["name"])
	}

	// Verify it shows up in list
	req2 := httptest.NewRequest(http.MethodGet, "/api/config/acl/tokens", nil)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)
	var resp2 map[string]interface{}
	json.NewDecoder(w2.Body).Decode(&resp2)
	list := resp2["data"].([]interface{})
	if len(list) != 1 {
		t.Fatalf("expected 1 token, got %d", len(list))
	}
}

func TestTokensDelete(t *testing.T) {
	mux := setup(t)

	// Create first
	body := `{"name":"temp-token","userid":"admin@local","enabled":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/acl/tokens", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create failed: %d", w.Code)
	}

	// Delete
	req2 := httptest.NewRequest(http.MethodDelete, "/api/config/acl/tokens/temp-token", nil)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w2.Code, w2.Body.String())
	}

	// Verify empty
	req3 := httptest.NewRequest(http.MethodGet, "/api/config/acl/tokens", nil)
	w3 := httptest.NewRecorder()
	mux.ServeHTTP(w3, req3)
	var resp map[string]interface{}
	json.NewDecoder(w3.Body).Decode(&resp)
	list := resp["data"].([]interface{})
	if len(list) != 0 {
		t.Fatalf("expected 0 tokens after delete, got %d", len(list))
	}
}

func TestPermissionsListEmpty(t *testing.T) {
	mux := setup(t)

	req := httptest.NewRequest(http.MethodGet, "/api/config/acl/permissions", nil)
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
	data := resp["data"].([]interface{})
	if len(data) != 0 {
		t.Fatalf("expected empty list, got %d items", len(data))
	}
}

func TestPermissionsCreate(t *testing.T) {
	mux := setup(t)

	body := `{"name":"ds-admin","path":"/datastore/backups","ugid":"admin@local","role":"DatastoreAdmin","propagate":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/acl/permissions", bytes.NewBufferString(body))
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
	if data["name"] != "ds-admin" {
		t.Fatalf("expected name=ds-admin, got %v", data["name"])
	}
	if data["role"] != "DatastoreAdmin" {
		t.Fatalf("expected role=DatastoreAdmin, got %v", data["role"])
	}
}

func TestPermissionsDelete(t *testing.T) {
	mux := setup(t)

	// Create first
	body := `{"name":"temp-perm","path":"/","ugid":"user@local","role":"NoAccess","propagate":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/acl/permissions", bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create failed: %d", w.Code)
	}

	// Delete
	req2 := httptest.NewRequest(http.MethodDelete, "/api/config/acl/permissions/temp-perm", nil)
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w2.Code, w2.Body.String())
	}

	// Verify empty
	req3 := httptest.NewRequest(http.MethodGet, "/api/config/acl/permissions", nil)
	w3 := httptest.NewRecorder()
	mux.ServeHTTP(w3, req3)
	var resp map[string]interface{}
	json.NewDecoder(w3.Body).Decode(&resp)
	list := resp["data"].([]interface{})
	if len(list) != 0 {
		t.Fatalf("expected 0 permissions after delete, got %d", len(list))
	}
}
