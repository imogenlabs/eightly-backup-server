package config

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
)

func setup(t *testing.T) (*Handler, *http.ServeMux) {
	t.Helper()
	dir := t.TempDir()
	mgr := cfg.NewTestManager(dir)
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return h, mux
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

// --- Remotes ---

func TestRemotes_EmptyList(t *testing.T) {
	_, mux := setup(t)
	req := httptest.NewRequest(http.MethodGet, "/api/config/remotes", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatal("expected success=true")
	}
	var list []cfg.Remote
	json.Unmarshal(resp.Data, &list)
	if len(list) != 0 {
		t.Fatalf("expected empty list, got %d items", len(list))
	}
}

func TestRemotes_CreateAndList(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"target1","host":"10.0.0.1","port":8007,"auth_id":"admin@local","allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/remotes", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatalf("expected success: %s", resp.Error)
	}

	// List should have 1
	req = httptest.NewRequest(http.MethodGet, "/api/config/remotes", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	resp = decode(t, rec)
	var list []cfg.Remote
	json.Unmarshal(resp.Data, &list)
	if len(list) != 1 {
		t.Fatalf("expected 1 remote, got %d", len(list))
	}
	if list[0].Name != "target1" {
		t.Fatalf("expected target1, got %s", list[0].Name)
	}
}

func TestRemotes_Delete(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"todel","host":"10.0.0.2","allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/remotes", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/config/remotes/todel", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d", rec.Code)
	}

	// Verify gone
	req = httptest.NewRequest(http.MethodGet, "/api/config/remotes", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp := decode(t, rec)
	var list []cfg.Remote
	json.Unmarshal(resp.Data, &list)
	if len(list) != 0 {
		t.Fatalf("expected 0 after delete, got %d", len(list))
	}
}

func TestRemotes_DuplicateName(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"dup","host":"10.0.0.1","allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/remotes", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first create failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/config/remotes", bytes.NewBufferString(body))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate, got %d", rec.Code)
	}
	resp := decode(t, rec)
	if resp.Success {
		t.Fatal("expected success=false for duplicate")
	}
}

func TestRemotes_DefaultPort(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"noport","host":"10.0.0.5","allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/remotes", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/config/remotes/noport", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp := decode(t, rec)
	var r cfg.Remote
	json.Unmarshal(resp.Data, &r)
	if r.Port != 8007 {
		t.Fatalf("expected default port 8007, got %d", r.Port)
	}
}

// --- Traffic Control ---

func TestTraffic_EmptyList(t *testing.T) {
	_, mux := setup(t)
	req := httptest.NewRequest(http.MethodGet, "/api/config/traffic-control", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	resp := decode(t, rec)
	var list []cfg.TrafficRule
	json.Unmarshal(resp.Data, &list)
	if len(list) != 0 {
		t.Fatalf("expected empty list, got %d", len(list))
	}
}

func TestTraffic_CreateAndList(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"night-limit","rate_in":"10mbps","rate_out":"5mbps","network":"192.168.0.0/16"}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/traffic-control", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/config/traffic-control", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp := decode(t, rec)
	var list []cfg.TrafficRule
	json.Unmarshal(resp.Data, &list)
	if len(list) != 1 {
		t.Fatalf("expected 1, got %d", len(list))
	}
	if list[0].RateIn != "10mbps" {
		t.Fatalf("expected 10mbps, got %s", list[0].RateIn)
	}
}

func TestTraffic_Delete(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"del-rule","rate_in":"1mbps"}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/traffic-control", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/config/traffic-control/del-rule", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/config/traffic-control", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp := decode(t, rec)
	var list []cfg.TrafficRule
	json.Unmarshal(resp.Data, &list)
	if len(list) != 0 {
		t.Fatalf("expected 0 after delete, got %d", len(list))
	}
}

func TestTraffic_DuplicateName(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"dup-rule","rate_in":"5mbps"}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/traffic-control", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first create failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/config/traffic-control", bytes.NewBufferString(body))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

// --- Notifications ---

func TestNotifications_EmptyList(t *testing.T) {
	_, mux := setup(t)
	req := httptest.NewRequest(http.MethodGet, "/api/config/notifications", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	resp := decode(t, rec)
	var list []cfg.Notification
	json.Unmarshal(resp.Data, &list)
	if len(list) != 0 {
		t.Fatalf("expected empty, got %d", len(list))
	}
}

func TestNotifications_CreateAndList(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"slack-hook","type":"webhook","endpoint":"https://hooks.slack.com/xxx","enabled":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/notifications", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/config/notifications", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	resp := decode(t, rec)
	var list []cfg.Notification
	json.Unmarshal(resp.Data, &list)
	if len(list) != 1 {
		t.Fatalf("expected 1, got %d", len(list))
	}
	if list[0].Type != "webhook" {
		t.Fatalf("expected webhook, got %s", list[0].Type)
	}
}

func TestNotifications_Delete(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"del-notif","type":"smtp","endpoint":"smtp://x","allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/notifications", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/config/notifications/del-notif", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d", rec.Code)
	}
}

func TestNotifications_DuplicateName(t *testing.T) {
	_, mux := setup(t)

	body := `{"name":"dup-notif","type":"webhook","endpoint":"http://x","allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/notifications", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first create failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/config/notifications", bytes.NewBufferString(body))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestNotifications_Test(t *testing.T) {
	_, mux := setup(t)

	// Local stand-in for the target so the test never depends on a real host
	// resolving — passes identically on hosted and self-hosted CI.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	body := `{"name":"test-target","type":"gotify","endpoint":"` + srv.URL + `","enabled":true,"allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/config/notifications", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/config/notifications/test-target/test", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("test endpoint failed: %d", rec.Code)
	}
	resp := decode(t, rec)
	if !resp.Success {
		t.Fatal("expected success=true for test endpoint")
	}
	var data map[string]string
	json.Unmarshal(resp.Data, &data)
	if data["status"] != "ok" {
		t.Fatalf("expected status=ok, got %s", data["status"])
	}
}

func TestNotifications_TestNotFound(t *testing.T) {
	_, mux := setup(t)

	req := httptest.NewRequest(http.MethodPost, "/api/config/notifications/nonexistent/test", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}
