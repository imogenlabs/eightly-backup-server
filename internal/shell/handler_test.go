package shell

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

func TestHandleShell_RejectsUnauthenticated(t *testing.T) {
	h := &Handler{}
	req := httptest.NewRequest(http.MethodGet, "/api/shell/ws", nil)
	rec := httptest.NewRecorder()

	h.handleShell(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated, got %d", rec.Code)
	}
	var resp map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp["error"] != "admin access required" {
		t.Fatalf("expected 'admin access required', got %v", resp["error"])
	}
}

func TestHandleShell_RejectsNonAdmin(t *testing.T) {
	h := &Handler{}
	req := httptest.NewRequest(http.MethodGet, "/api/shell/ws", nil)
	req = auth.WithUser(req, &auth.User{
		ID:       "user-1",
		Username: "viewer",
		Role:     "viewer",
	})
	rec := httptest.NewRecorder()

	h.handleShell(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d", rec.Code)
	}
}

func TestCheckOrigin_AllowsSameOrigin(t *testing.T) {
	h := NewHandler(nil)

	req := httptest.NewRequest(http.MethodGet, "/api/shell/ws", nil)
	req.Host = "backup.eight.ly"
	req.Header.Set("Origin", "https://backup.eight.ly")

	if !h.checkOrigin(req) {
		t.Fatal("expected same-origin to be allowed")
	}
}

func TestCheckOrigin_RejectsCrossOrigin(t *testing.T) {
	h := NewHandler(nil)

	req := httptest.NewRequest(http.MethodGet, "/api/shell/ws", nil)
	req.Host = "backup.eight.ly"
	req.Header.Set("Origin", "https://evil.example.com")

	if h.checkOrigin(req) {
		t.Fatal("expected cross-origin to be rejected")
	}
}

func TestCheckOrigin_RejectsEmptyOrigin(t *testing.T) {
	h := NewHandler(nil)

	req := httptest.NewRequest(http.MethodGet, "/api/shell/ws", nil)
	req.Host = "backup.eight.ly"
	// No Origin header: denied for the root shell socket (SA-025 / EBS-96).

	if h.checkOrigin(req) {
		t.Fatal("expected empty origin to be rejected on the shell socket")
	}
}

func TestCheckOrigin_AllowsHTTPOrigin(t *testing.T) {
	h := NewHandler(nil)

	req := httptest.NewRequest(http.MethodGet, "/api/shell/ws", nil)
	req.Host = "localhost:8007"
	req.Header.Set("Origin", "http://localhost:8007")

	if !h.checkOrigin(req) {
		t.Fatal("expected http origin matching host to be allowed")
	}
}
