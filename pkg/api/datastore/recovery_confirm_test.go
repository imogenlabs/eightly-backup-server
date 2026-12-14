package datastore

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

func issueChallenge(t *testing.T, mux http.Handler, store string) (string, []byte) {
	t.Helper()
	rec := post(mux, "/api/datastores/"+store+"/recovery-key/challenge", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST challenge = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var resp struct {
		Success bool `json:"success"`
		Data    struct {
			ID        string `json:"id"`
			Challenge string `json:"challenge"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode challenge response: %v", err)
	}
	chal, err := base64.StdEncoding.DecodeString(resp.Data.Challenge)
	if err != nil {
		t.Fatalf("decode challenge base64: %v", err)
	}
	if len(chal) != bkp.RecoveryKeyChallengeBytes || resp.Data.ID == "" {
		t.Fatalf("unexpected challenge payload: id=%q len=%d", resp.Data.ID, len(chal))
	}
	return resp.Data.ID, chal
}

func TestRecoveryKeyConfirm_RightKeyAndReadinessTimestamp(t *testing.T) {
	h, mux := runNowFixture(t, "vault")
	cur := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return cur }
	h.now = clock
	h.recoveryChallenges = bkp.NewRecoveryKeyChallengeStoreWithClock(clock)
	h.recoveryConfirmLimiter = bkp.NewRecoveryKeyConfirmLimiterWithClock(clock)

	storePath := h.mgr.Get("vault").Path
	mk, err := chunkfmt.LoadOrCreateMasterKey(storePath)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	id, chal := issueChallenge(t, mux, "vault")
	macBytes := bkp.RecoveryKeyConfirmMAC(mk, "vault", chal)
	macB64 := base64.StdEncoding.EncodeToString(macBytes)
	body, _ := json.Marshal(map[string]string{"id": id, "mac": macB64})

	rec := post(mux, "/api/datastores/vault/recovery-key/confirm", string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm with right key = %d %s, want 200", rec.Code, rec.Body.String())
	}

	var resp struct {
		Success bool `json:"success"`
		Data    struct {
			Confirmed   bool      `json:"confirmed"`
			ConfirmedAt time.Time `json:"confirmed_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode confirm response: %v", err)
	}
	if !resp.Success || !resp.Data.Confirmed || !resp.Data.ConfirmedAt.Equal(cur) {
		t.Fatalf("unexpected confirm response: %+v", resp)
	}

	// Readiness report must surface recovery_key_confirmed_at.
	rep, err := bkp.Readiness(storePath, cur)
	if err != nil {
		t.Fatalf("Readiness: %v", err)
	}
	if rep.RecoveryKeyConfirmedAt == nil || !rep.RecoveryKeyConfirmedAt.Equal(cur) {
		t.Fatalf("RecoveryKeyConfirmedAt = %v, want %v", rep.RecoveryKeyConfirmedAt, cur)
	}

	// Security log must record the attempt and never contain the key or the MAC.
	logs := logBuf.String()
	if !strings.Contains(logs, "[SECURITY] datastore.recovery_key_confirm") || !strings.Contains(logs, "result=confirmed") {
		t.Errorf("missing expected security log line: %s", logs)
	}
	if strings.Contains(logs, hex.EncodeToString(mk[:])) {
		t.Error("security log leaked master key hex")
	}
	if strings.Contains(logs, macB64) {
		t.Error("security log leaked confirmation MAC")
	}

	// Reusing the same challenge id must be refused even with the right MAC.
	recReuse := post(mux, "/api/datastores/vault/recovery-key/confirm", string(body))
	if recReuse.Code != http.StatusBadRequest {
		t.Fatalf("reused challenge = %d %s, want 400", recReuse.Code, recReuse.Body.String())
	}
}

func TestRecoveryKeyConfirm_WrongKeyAndExpiredChallenge(t *testing.T) {
	h, mux := runNowFixture(t, "vault")
	cur := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return cur }
	h.now = clock
	h.recoveryChallenges = bkp.NewRecoveryKeyChallengeStoreWithClock(clock)
	h.recoveryConfirmLimiter = bkp.NewRecoveryKeyConfirmLimiterWithClock(clock)

	storePath := h.mgr.Get("vault").Path
	mk, err := chunkfmt.LoadOrCreateMasterKey(storePath)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong key -> plain error message, never stored as confirmed.
	id, chal := issueChallenge(t, mux, "vault")
	wrongKey := mk
	wrongKey[0] ^= 0xff
	wrongMAC := base64.StdEncoding.EncodeToString(bkp.RecoveryKeyConfirmMAC(wrongKey, "vault", chal))
	body, _ := json.Marshal(map[string]string{"id": id, "mac": wrongMAC})

	rec := post(mux, "/api/datastores/vault/recovery-key/confirm", string(body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong key = %d %s, want 400", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "this is not the recovery key for this datastore") {
		t.Fatalf("wrong key message = %s, want plain mismatch error", rec.Body.String())
	}
	rep, err := bkp.Readiness(storePath, cur)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RecoveryKeyConfirmedAt != nil {
		t.Fatalf("wrong key must not set RecoveryKeyConfirmedAt, got %v", rep.RecoveryKeyConfirmedAt)
	}

	// Expired challenge (> 5 minutes) -> refused even with right key.
	id2, chal2 := issueChallenge(t, mux, "vault")
	cur = cur.Add(bkp.RecoveryKeyChallengeTTL + time.Second)
	rightMAC := base64.StdEncoding.EncodeToString(bkp.RecoveryKeyConfirmMAC(mk, "vault", chal2))
	body2, _ := json.Marshal(map[string]string{"id": id2, "mac": rightMAC})
	recExp := post(mux, "/api/datastores/vault/recovery-key/confirm", string(body2))
	if recExp.Code != http.StatusBadRequest {
		t.Fatalf("expired challenge = %d %s, want 400", recExp.Code, recExp.Body.String())
	}
}

func TestRecoveryKeyConfirm_RateLimit(t *testing.T) {
	h, mux := runNowFixture(t, "vault")
	cur := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return cur }
	h.now = clock
	h.recoveryChallenges = bkp.NewRecoveryKeyChallengeStoreWithClock(clock)
	h.recoveryConfirmLimiter = bkp.NewRecoveryKeyConfirmLimiterWithClock(clock)

	storePath := h.mgr.Get("vault").Path
	mk, err := chunkfmt.LoadOrCreateMasterKey(storePath)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := mk
	wrongKey[0] ^= 0x01

	for i := 0; i < bkp.RecoveryKeyConfirmLimit; i++ {
		id, chal := issueChallenge(t, mux, "vault")
		mac := base64.StdEncoding.EncodeToString(bkp.RecoveryKeyConfirmMAC(wrongKey, "vault", chal))
		body, _ := json.Marshal(map[string]string{"id": id, "mac": mac})
		rec := post(mux, "/api/datastores/vault/recovery-key/confirm", string(body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d = %d %s, want 400", i+1, rec.Code, rec.Body.String())
		}
	}

	// 6th attempt within 15 minutes returns 429.
	id, chal := issueChallenge(t, mux, "vault")
	mac := base64.StdEncoding.EncodeToString(bkp.RecoveryKeyConfirmMAC(mk, "vault", chal))
	body, _ := json.Marshal(map[string]string{"id": id, "mac": mac})
	rec := post(mux, "/api/datastores/vault/recovery-key/confirm", string(body))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt = %d %s, want 429", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header on 429 response")
	}
}

func TestRecoveryKeyConfirm_UnknownDatastoreAndNonAdmin(t *testing.T) {
	h, mux := runNowFixture(t, "vault")
	if _, err := chunkfmt.LoadOrCreateMasterKey(h.mgr.Get("vault").Path); err != nil {
		t.Fatal(err)
	}

	// Unknown datastore returns 404 on both challenge and confirm.
	if rec := post(mux, "/api/datastores/ghost/recovery-key/challenge", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown datastore challenge = %d, want 404", rec.Code)
	}
	if rec := post(mux, "/api/datastores/ghost/recovery-key/confirm", `{"id":"x","mac":"y"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown datastore confirm = %d, want 404", rec.Code)
	}

	// Non-admin user is refused (403) by auth middleware on both routes.
	tmp := t.TempDir()
	authSvc, err := auth.NewService(filepath.Join(tmp, "users.json"), filepath.Join(tmp, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.Store.Create("admin", "", "admin", "secret123", false); err != nil {
		t.Fatal(err)
	}
	bob, err := authSvc.Store.Create("bob", "", "user", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	cookieRec := httptest.NewRecorder()
	if err := authSvc.Session.Issue(cookieRec, httptest.NewRequest(http.MethodGet, "/", nil), bob.ID, authSvc.Store.TokenVersionOf(bob.ID)); err != nil {
		t.Fatal(err)
	}
	var sessCookie *http.Cookie
	for _, c := range cookieRec.Result().Cookies() {
		if c.Name == auth.CookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}

	rawMux := http.NewServeMux()
	h.RegisterRoutes(rawMux)
	protected := authSvc.Middleware(rawMux)

	for _, path := range []string{
		"/api/datastores/vault/recovery-key/challenge",
		"/api/datastores/vault/recovery-key/confirm",
	} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.AddCookie(sessCookie)
		req.AddCookie(&http.Cookie{Name: auth.CSRFCookieName, Value: "csrf-tok"})
		req.Header.Set(auth.CSRFHeader, "csrf-tok")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("non-admin POST %s = %d, want 403", path, rec.Code)
		}
	}
}
