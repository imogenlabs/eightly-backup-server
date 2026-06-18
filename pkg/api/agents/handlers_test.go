package agents

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
)

func decodeData(t *testing.T, body *bytes.Buffer) map[string]interface{} {
	t.Helper()
	var env struct {
		Success bool                   `json:"success"`
		Data    map[string]interface{} `json:"data"`
		Error   string                 `json:"error"`
	}
	if err := json.NewDecoder(body).Decode(&env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return env.Data
}

func TestEnrollFlow(t *testing.T) {
	mgr := cfg.NewTestManager(t.TempDir())
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1) mint an enrollment token
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/agents/enroll-tokens",
		bytes.NewReader([]byte(`{"name":"laptop-enroll","ttl_minutes":60}`))))
	if w.Code != 200 {
		t.Fatalf("mint: want 200 got %d: %s", w.Code, w.Body.String())
	}
	enrollTok, _ := decodeData(t, w.Body)["token"].(string)
	if enrollTok == "" {
		t.Fatal("mint returned no token")
	}

	// 2) enroll with it -> issued API token
	enroll := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"token": enrollTok, "agent": "host1"})
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/agents/enroll", bytes.NewReader(body)))
		return rr
	}
	w = enroll()
	if w.Code != 200 {
		t.Fatalf("enroll: want 200 got %d: %s", w.Code, w.Body.String())
	}
	apiTok, _ := decodeData(t, w.Body)["token"].(string)
	if apiTok == "" {
		t.Fatal("enroll returned no API token")
	}

	// 3) the issued token authenticates
	if _, _, ok := mgr.VerifyAPIToken(apiTok, time.Now()); !ok {
		t.Fatal("issued API token does not verify")
	}

	// 4) reuse of the (now consumed) enrollment token must fail
	if w2 := enroll(); w2.Code != http.StatusUnauthorized {
		t.Fatalf("reuse: want 401 got %d", w2.Code)
	}
}

func TestEnrollExpiredTokenRejected(t *testing.T) {
	mgr := cfg.NewTestManager(t.TempDir())
	pt, hash, _ := cfg.GenerateEnrollToken()
	_, _ = mgr.EnrollTokens.Create(cfg.EnrollToken{
		Name: "old", SecretHash: hash,
		Expire: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
	})
	if _, ok := mgr.ConsumeEnrollToken(pt, "host", time.Now()); ok {
		t.Fatal("expired enrollment token should be rejected")
	}
}
