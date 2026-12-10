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

// Real hostnames carry dots and other characters token names reject. Found on
// a Mac named like "Example-Dev-iMac.local": the enrollment token was spent and the
// agent got a 500, then a 401 on retry.
func TestEnrollAcceptsRealHostnames(t *testing.T) {
	mgr := cfg.NewTestManager(t.TempDir())
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	for i, host := range []string{"Example-iMac.local", "db1.example.com", "My Mac", "srv_01"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/agents/enroll-tokens",
			bytes.NewReader([]byte(`{"name":"host-`+string(rune('a'+i))+`","ttl_minutes":60}`))))
		enrollTok, _ := decodeData(t, w.Body)["token"].(string)
		body, _ := json.Marshal(map[string]string{"token": enrollTok, "agent": host})
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/agents/enroll", bytes.NewReader(body)))
		if rr.Code != 200 {
			t.Fatalf("%q: want 200 got %d: %s", host, rr.Code, rr.Body.String())
		}
		apiTok, _ := decodeData(t, rr.Body)["token"].(string)
		if _, _, ok := mgr.VerifyAPIToken(apiTok, time.Now()); !ok {
			t.Fatalf("%q: issued API token does not verify", host)
		}
	}
}

func TestEnrollRateLimited(t *testing.T) {
	mgr := cfg.NewTestManager(t.TempDir())
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// Fire from a single IP with a bogus token; the first enrollBurst attempts
	// reach the handler (401 for the bad token), then the limiter takes over (429).
	send := func() int {
		rr := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"token": "nope", "agent": "host1"})
		req := httptest.NewRequest(http.MethodPost, "/api/agents/enroll", bytes.NewReader(body))
		req.RemoteAddr = "203.0.113.7:5555"
		mux.ServeHTTP(rr, req)
		return rr.Code
	}
	for i := 0; i < enrollBurst; i++ {
		if code := send(); code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d throttled too early", i+1)
		}
	}
	if code := send(); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after burst, got %d", code)
	}
}

func TestEnrollLimiterWindowResets(t *testing.T) {
	l := newEnrollLimiter()
	base := time.Now()
	l.now = func() time.Time { return base }
	for i := 0; i < enrollBurst; i++ {
		if _, ok := l.allow("1.2.3.4"); !ok {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	if _, ok := l.allow("1.2.3.4"); ok {
		t.Fatal("expected throttle after burst")
	}
	// Advancing past the window clears the counter.
	l.now = func() time.Time { return base.Add(enrollWindow + time.Second) }
	if _, ok := l.allow("1.2.3.4"); !ok {
		t.Fatal("expected allow after window reset")
	}
	// A different IP has its own budget.
	l.now = func() time.Time { return base }
	if _, ok := l.allow("5.6.7.8"); !ok {
		t.Fatal("a fresh IP should be allowed")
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
