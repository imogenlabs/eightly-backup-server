package apierr

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWriteError_DoesNotLeakDetail is the EBS-128 regression gate: the central
// helper must put only the caller-authored publicMsg in the response body and
// keep the underlying error (which may carry paths, OS internals, secrets) out
// of it.
//
// SABOTAGE CHECK: change WriteError to encode detail.Error() into the body and
// this test goes RED.
func TestWriteError_DoesNotLeakDetail(t *testing.T) {
	secret := "open /var/lib/eightly-backup/secret.json: permission denied"
	detail := errors.New(secret)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/datastores", nil)
	WriteError(rec, req, http.StatusInternalServerError, "could not create datastore", detail)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, secret) || strings.Contains(body, "/var/lib") || strings.Contains(body, "permission denied") {
		t.Fatalf("response leaked detail: %s", body)
	}

	var resp struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Success {
		t.Fatal("expected success=false")
	}
	if resp.Error != "could not create datastore" {
		t.Fatalf("expected public message, got %q", resp.Error)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected JSON content type, got %q", ct)
	}
}

// TestWriteError_NilDetail confirms a nil detail is fine (no logging, public
// message still returned) — the path used for safe validation errors.
func TestWriteError_NilDetail(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	WriteError(rec, req, http.StatusBadRequest, "name required", nil)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "name required") {
		t.Fatalf("expected public message in body: %s", rec.Body.String())
	}
}
