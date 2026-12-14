package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

type checksEnv struct {
	t       *testing.T
	store   string
	dir     string
	handler *Handler
	mux     *http.ServeMux
	owner   *auth.User
	other   *auth.User
	admin   *auth.User
}

func newChecksEnv(t *testing.T) *checksEnv {
	t.Helper()
	dir := t.TempDir()
	owner := &auth.User{ID: "u-owner", Username: "alice", Role: "user"}
	other := &auth.User{ID: "u-other", Username: "bob", Role: "user"}
	admin := &auth.User{ID: "u-admin", Username: "admin", Role: "admin"}

	cfg := ds.TestConfig("mystore", dir)
	cfg.Owner = owner.ID
	mgr := ds.NewTestManager(cfg)
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	return &checksEnv{
		t:       t,
		store:   "mystore",
		dir:     dir,
		handler: h,
		mux:     mux,
		owner:   owner,
		other:   other,
		admin:   admin,
	}
}

func (e *checksEnv) makeSnapshot(bType, bID, bTime string, pathFormat int) string {
	e.t.Helper()
	snapDir := filepath.Join(e.dir, bType, bID, bTime)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		e.t.Fatal(err)
	}
	m := &chunkfmt.Manifest{
		BackupType: bType,
		BackupID:   bID,
		BackupTime: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		PathFormat: pathFormat,
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		e.t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (e *checksEnv) post(path string, body any, u *auth.User, tokenName string) *httptest.ResponseRecorder {
	e.t.Helper()
	var raw []byte
	switch v := body.(type) {
	case string:
		raw = []byte(v)
	default:
		var err error
		raw, err = json.Marshal(v)
		if err != nil {
			e.t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	if u != nil {
		req = auth.WithUser(req, u)
	}
	if tokenName != "" {
		req = auth.WithTokenName(req, tokenName)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *checksEnv) get(path string, u *auth.User, tokenName string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if u != nil {
		req = auth.WithUser(req, u)
	}
	if tokenName != "" {
		req = auth.WithTokenName(req, tokenName)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func decodeCheckList(t *testing.T, body *bytes.Buffer) []bkp.CheckRecord {
	t.Helper()
	var env struct {
		Success bool              `json:"success"`
		Data    []bkp.CheckRecord `json:"data"`
		Error   string            `json:"error"`
	}
	if err := json.NewDecoder(body).Decode(&env); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !env.Success {
		t.Fatalf("expected success=true, got error=%q", env.Error)
	}
	return env.Data
}

func captureLogs(fn func()) string {
	var buf bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}()
	fn()
	return buf.String()
}

func TestReportAndListChecks_RoundTrip(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("host", "Example-iMac.local", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	claimed := time.Date(2026, 4, 1, 12, 15, 0, 0, time.UTC)
	before := time.Now().UTC().Add(-time.Second)

	// Token name uses handleEnroll's sanitized form: dots become hyphens.
	// Body also attempts to spoof reporter and received_at; both must be ignored.
	body := map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"reporter":        "server",
		"received_at":     "1999-01-01T00:00:00Z",
		"claimed_at":      claimed,
		"files_checked":   42,
		"files_total":     42,
		"bytes_checked":   1048576,
		"duration_ms":     950,
		"outcome":         "all_came_back",
		"summary":         "all 42 files verified",
		"key_used":        "password",
	}

	w := env.post("/api/checks/mystore/host/Example-iMac.local/2026-04-01T12:00:00Z", body, env.owner, "agent-Example-iMac-local")
	if w.Code != http.StatusOK {
		t.Fatalf("POST status = %d, want 200: %s", w.Code, w.Body.String())
	}
	after := time.Now().UTC().Add(time.Second)

	// Owner reads back via browser session (no token name).
	gw := env.get("/api/checks/mystore", env.owner, "")
	if gw.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200: %s", gw.Code, gw.Body.String())
	}
	records := decodeCheckList(t, gw.Body)
	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}
	got := records[0]
	if got.Datastore != "mystore" || got.BackupType != "host" || got.BackupID != "Example-iMac.local" || got.BackupTime != "2026-04-01T12:00:00Z" {
		t.Fatalf("unexpected identity fields: %+v", got)
	}
	if got.Reporter != "Example-iMac-local" {
		t.Fatalf("reporter = %q, want Example-iMac-local (body must not override login)", got.Reporter)
	}
	if got.ReceivedAt.Before(before) || got.ReceivedAt.After(after) {
		t.Fatalf("received_at = %v, expected server clock between %v and %v", got.ReceivedAt, before, after)
	}
	if got.ClaimedAt == nil || !got.ClaimedAt.Equal(claimed) {
		t.Fatalf("claimed_at = %v, want %v", got.ClaimedAt, claimed)
	}
	if got.ManifestSHA256 != hash || got.Kind != bkp.CheckKindRecovery || got.Outcome != bkp.CheckOutcomeAllCameBack {
		t.Fatalf("unexpected record payload: %+v", got)
	}
}

func TestReportCheck_AuthAndAuthorizationRefusals(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("host", "box-b", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	goodBody := map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"files_checked":   5,
		"files_total":     5,
		"outcome":         "all_came_back",
	}

	t.Run("browser session refused 403", func(t *testing.T) {
		logs := captureLogs(func() {
			w := env.post("/api/checks/mystore/host/box-b/2026-04-01T12:00:00Z", goodBody, env.owner, "")
			if w.Code != http.StatusForbidden {
				t.Fatalf("browser session status = %d, want 403: %s", w.Code, w.Body.String())
			}
		})
		if !strings.Contains(logs, "[SECURITY]") || !strings.Contains(logs, "checks.report_refused") {
			t.Fatalf("expected [SECURITY] checks.report_refused log, got: %q", logs)
		}
	})

	t.Run("non-agent API token refused 403", func(t *testing.T) {
		w := env.post("/api/checks/mystore/host/box-b/2026-04-01T12:00:00Z", goodBody, env.owner, "sync-token")
		if w.Code != http.StatusForbidden {
			t.Fatalf("non-agent token status = %d, want 403", w.Code)
		}
	})

	t.Run("agent a reporting on backup b refused 403", func(t *testing.T) {
		logs := captureLogs(func() {
			w := env.post("/api/checks/mystore/host/box-b/2026-04-01T12:00:00Z", goodBody, env.owner, "agent-box-a")
			if w.Code != http.StatusForbidden {
				t.Fatalf("cross-machine report status = %d, want 403: %s", w.Code, w.Body.String())
			}
		})
		if !strings.Contains(logs, "[SECURITY]") || !strings.Contains(logs, "checks.report_refused") {
			t.Fatalf("expected [SECURITY] log for cross-machine report, got: %q", logs)
		}
	})

	t.Run("non-owner gets 404 on POST and GET", func(t *testing.T) {
		pw := env.post("/api/checks/mystore/host/box-b/2026-04-01T12:00:00Z", goodBody, env.other, "agent-box-b")
		if pw.Code != http.StatusNotFound {
			t.Fatalf("non-owner POST status = %d, want 404", pw.Code)
		}
		gw := env.get("/api/checks/mystore", env.other, "")
		if gw.Code != http.StatusNotFound {
			t.Fatalf("non-owner GET status = %d, want 404", gw.Code)
		}
	})

	t.Run("unknown datastore gets 404 on POST and GET", func(t *testing.T) {
		pw := env.post("/api/checks/nope/host/box-b/2026-04-01T12:00:00Z", goodBody, env.owner, "agent-box-b")
		if pw.Code != http.StatusNotFound {
			t.Fatalf("unknown datastore POST status = %d, want 404", pw.Code)
		}
		gw := env.get("/api/checks/nope", env.owner, "")
		if gw.Code != http.StatusNotFound {
			t.Fatalf("unknown datastore GET status = %d, want 404", gw.Code)
		}
	})
}

func TestReportCheck_PayloadRefusals(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("host", "box-a", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	sealedHash := env.makeSnapshot("host", "box-a", "2026-04-02T12:00:00Z", 3)

	t.Run("wrong manifest hash returns 409", func(t *testing.T) {
		body := map[string]any{
			"manifest_sha256": strings.Repeat("a", 64),
			"kind":            "recovery",
			"files_checked":   5,
			"files_total":     5,
			"outcome":         "all_came_back",
		}
		logs := captureLogs(func() {
			w := env.post("/api/checks/mystore/host/box-a/2026-04-01T12:00:00Z", body, env.owner, "agent-box-a")
			if w.Code != http.StatusConflict {
				t.Fatalf("wrong hash status = %d, want 409: %s", w.Code, w.Body.String())
			}
		})
		if !strings.Contains(logs, "checks.report_refused") {
			t.Fatalf("expected security log on hash mismatch, got %q", logs)
		}
	})

	t.Run("storage kind from agent refused", func(t *testing.T) {
		body := map[string]any{
			"manifest_sha256": hash,
			"kind":            "storage",
			"files_checked":   5,
			"files_total":     5,
			"outcome":         "all_came_back",
		}
		w := env.post("/api/checks/mystore/host/box-a/2026-04-01T12:00:00Z", body, env.owner, "agent-box-a")
		if w.Code != http.StatusForbidden {
			t.Fatalf("storage kind status = %d, want 403", w.Code)
		}
	})

	t.Run("unknown kind refused", func(t *testing.T) {
		body := map[string]any{
			"manifest_sha256": hash,
			"kind":            "magic",
			"files_checked":   5,
			"files_total":     5,
			"outcome":         "all_came_back",
		}
		w := env.post("/api/checks/mystore/host/box-a/2026-04-01T12:00:00Z", body, env.owner, "agent-box-a")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("unknown kind status = %d, want 400", w.Code)
		}
	})

	t.Run("failed_paths on sealed backup refused", func(t *testing.T) {
		body := map[string]any{
			"manifest_sha256": sealedHash,
			"kind":            "recovery",
			"files_checked":   5,
			"files_total":     5,
			"outcome":         "failed",
			"failed_count":    1,
			"failed_paths":    []string{"/private/doc.txt"},
		}
		w := env.post("/api/checks/mystore/host/box-a/2026-04-02T12:00:00Z", body, env.owner, "agent-box-a")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("sealed backup with paths status = %d, want 400: %s", w.Code, w.Body.String())
		}
	})

	t.Run("body larger than 64 KiB refused", func(t *testing.T) {
		oversized := `{"manifest_sha256":"` + hash + `","kind":"recovery","outcome":"all_came_back","summary":"` + strings.Repeat("a", maxCheckBodyBytes+100) + `"}`
		w := env.post("/api/checks/mystore/host/box-a/2026-04-01T12:00:00Z", oversized, env.owner, "agent-box-a")
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body status = %d, want 413", w.Code)
		}
	})
}

func TestReportCheck_RateLimit(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("host", "box-a", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	base := time.Date(2026, 4, 1, 14, 0, 0, 0, time.UTC)
	env.handler.limiter.now = func() time.Time { return base }

	body := map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"files_checked":   1,
		"files_total":     1,
		"outcome":         "all_came_back",
	}

	for i := 0; i < reportBurst; i++ {
		w := env.post("/api/checks/mystore/host/box-a/2026-04-01T12:00:00Z", body, env.owner, "agent-box-a")
		if w.Code != http.StatusOK {
			t.Fatalf("report #%d: status = %d, want 200", i+1, w.Code)
		}
	}

	// 31st report within the hour must return 429 with Retry-After.
	w := env.post("/api/checks/mystore/host/box-a/2026-04-01T12:00:00Z", body, env.owner, "agent-box-a")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("31st report: status = %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}

	// Advancing past the hour resets the budget.
	env.handler.limiter.now = func() time.Time { return base.Add(reportWindow + time.Second) }
	w2 := env.post("/api/checks/mystore/host/box-a/2026-04-01T12:00:00Z", body, env.owner, "agent-box-a")
	if w2.Code != http.StatusOK {
		t.Fatalf("after window reset: status = %d, want 200", w2.Code)
	}
}

func TestReportCheck_EndToEndWithAuthMiddleware(t *testing.T) {
	dir := t.TempDir()
	authSvc, err := auth.NewService(filepath.Join(dir, "users.json"), filepath.Join(dir, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := authSvc.Store.Create("alice", "", "user", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}

	authSvc.TokenInfoVerifier = func(bearer string) (string, string, string, bool) {
		if bearer == "ebs_agent_secret" {
			return owner.ID, "user", "agent-workstation", true
		}
		return "", "", "", false
	}

	storeDir := filepath.Join(dir, "store")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	storeCfg := ds.TestConfig("primary", storeDir)
	storeCfg.Owner = owner.ID
	dsMgr := ds.NewTestManager(storeCfg)

	// Create backup snapshot.
	snapDir := filepath.Join(storeDir, "host", "workstation", "2026-04-01T12:00:00Z")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "workstation",
		BackupTime: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	rawManifest, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rawManifest)
	hash := hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	NewHandler(dsMgr).RegisterRoutes(mux)
	fullHandler := authSvc.Middleware(mux)

	// Issue a browser session cookie for alice.
	cookieRec := httptest.NewRecorder()
	if err := authSvc.Session.Issue(cookieRec, httptest.NewRequest(http.MethodGet, "/", nil), owner.ID, authSvc.Store.TokenVersionOf(owner.ID)); err != nil {
		t.Fatal(err)
	}
	var sessCookie *http.Cookie
	for _, c := range cookieRec.Result().Cookies() {
		if c.Name == auth.CookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("failed to issue session cookie")
	}

	body, _ := json.Marshal(map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"files_checked":   3,
		"files_total":     3,
		"outcome":         "all_came_back",
	})

	// 1. Browser session POST (with valid CSRF) must be refused 403 by the handler.
	browserReq := httptest.NewRequest(http.MethodPost, "/api/checks/primary/host/workstation/2026-04-01T12:00:00Z", bytes.NewReader(body))
	browserReq.AddCookie(sessCookie)
	browserReq.AddCookie(&http.Cookie{Name: auth.CSRFCookieName, Value: "csrf123"})
	browserReq.Header.Set(auth.CSRFHeader, "csrf123")
	bw := httptest.NewRecorder()
	fullHandler.ServeHTTP(bw, browserReq)
	if bw.Code != http.StatusForbidden {
		t.Fatalf("browser POST status = %d, want 403: %s", bw.Code, bw.Body.String())
	}

	// 2. Agent bearer token POST succeeds.
	agentReq := httptest.NewRequest(http.MethodPost, "/api/checks/primary/host/workstation/2026-04-01T12:00:00Z", bytes.NewReader(body))
	agentReq.Header.Set("Authorization", "Bearer ebs_agent_secret")
	aw := httptest.NewRecorder()
	fullHandler.ServeHTTP(aw, agentReq)
	if aw.Code != http.StatusOK {
		t.Fatalf("agent POST status = %d, want 200: %s", aw.Code, aw.Body.String())
	}

	// 3. Browser session GET reads the recorded check.
	getReq := httptest.NewRequest(http.MethodGet, "/api/checks/primary", nil)
	getReq.AddCookie(sessCookie)
	gw := httptest.NewRecorder()
	fullHandler.ServeHTTP(gw, getReq)
	if gw.Code != http.StatusOK {
		t.Fatalf("browser GET status = %d, want 200: %s", gw.Code, gw.Body.String())
	}
	recs := decodeCheckList(t, gw.Body)
	if len(recs) != 1 || recs[0].Reporter != "workstation" {
		t.Fatalf("unexpected records: %+v", recs)
	}
}
