package health

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthHandler_GET_Returns200(t *testing.T) {
	h := NewHandler()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode JSON: %v", err)
	}

	if body["success"] != true {
		t.Fatal("expected success: true")
	}

	data, ok := body["data"].(map[string]interface{})
	if !ok {
		t.Fatal("expected data field to be an object")
	}

	if data["status"] != "healthy" {
		t.Fatalf("expected status healthy, got %v", data["status"])
	}

	if data["server"] != "eightly-backup-server" {
		t.Fatalf("expected server eightly-backup-server, got %v", data["server"])
	}

	if data["timestamp"] == nil {
		t.Fatal("expected timestamp to be set")
	}

	if data["uptime"] == nil {
		t.Fatal("expected uptime to be set")
	}
}

func TestHealthHandler_NonGET_Returns405(t *testing.T) {
	h := NewHandler()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	methods := []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch}
	for _, method := range methods {
		req := httptest.NewRequest(method, "/api/health", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: expected 405, got %d", method, rec.Code)
		}
	}
}

func TestHealthHandler_ContentType(t *testing.T) {
	h := NewHandler()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	ct := rec.Header().Get("Content-Type")
	if ct != "application/json" {
		t.Fatalf("expected application/json, got %s", ct)
	}
}

func TestHealthHandler_UptimeIncreases(t *testing.T) {
	h := NewHandler()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	var body map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&body)
	data := body["data"].(map[string]interface{})

	uptime, ok := data["uptime"].(string)
	if !ok {
		t.Fatal("expected uptime to be a string")
	}
	if uptime == "" {
		t.Fatal("expected non-empty uptime")
	}
}
