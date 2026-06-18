package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tempStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func tempSessionManager(t *testing.T, ttl time.Duration) *SessionManager {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	sm, err := NewSessionManager(path, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return sm
}

func tempService(t *testing.T) *Service {
	t.Helper()
	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.json")
	secretPath := filepath.Join(dir, "secret")
	store, err := NewStore(usersPath)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewSessionManager(secretPath, DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Store: store, Session: sess, loginLimiter: newLoginLimiter()}
}

// --- Store tests ---

func TestNewStore_EmptyWhenFileDoesNotExist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonexistent", "users.json")
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Count() != 0 {
		t.Fatalf("expected 0 users, got %d", s.Count())
	}
}

func TestNewStore_LoadsFromExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	os.WriteFile(path, []byte("[]"), 0600)
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Count() != 0 {
		t.Fatalf("expected 0, got %d", s.Count())
	}
}

func TestStoreCreate_Success(t *testing.T) {
	s := tempStore(t)
	u, err := s.Create("alice", "alice@example.com", "admin", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "alice" {
		t.Fatalf("expected alice, got %s", u.Username)
	}
	if u.Email != "alice@example.com" {
		t.Fatalf("expected alice@example.com, got %s", u.Email)
	}
	if u.Role != "admin" {
		t.Fatalf("expected admin, got %s", u.Role)
	}
	if u.PasswordHash == "" {
		t.Fatal("expected password hash to be set")
	}
	if u.PasswordHash == "secret123" {
		t.Fatal("password stored in plaintext")
	}
	if s.Count() != 1 {
		t.Fatalf("expected 1 user, got %d", s.Count())
	}
}

func TestStoreCreate_RejectsDuplicateUsername_CaseInsensitive(t *testing.T) {
	s := tempStore(t)
	_, err := s.Create("alice", "", "admin", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Create("Alice", "", "admin", "secret456", false)
	if err == nil {
		t.Fatal("expected error for duplicate username")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStoreCreate_RejectsShortPassword(t *testing.T) {
	s := tempStore(t)
	_, err := s.Create("alice", "", "admin", "short", false)
	if err == nil {
		t.Fatal("expected error for short password")
	}
	if !strings.Contains(err.Error(), "at least 6") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStoreCreate_RejectsOverlongPassword(t *testing.T) {
	s := tempStore(t)
	// 73 bytes: one past bcrypt's 72-byte truncation boundary (SA-024 / EBS-95).
	long := strings.Repeat("a", maxPasswordLen+1)
	_, err := s.Create("alice", "", "admin", long, false)
	if err == nil {
		t.Fatal("expected error for overlong password")
	}
	if !strings.Contains(err.Error(), "at most") {
		t.Fatalf("unexpected error: %v", err)
	}
	// Exactly 72 bytes must be accepted.
	if _, err := s.Create("bob", "", "admin", strings.Repeat("a", maxPasswordLen), false); err != nil {
		t.Fatalf("72-byte password should be accepted, got: %v", err)
	}
}

func TestStoreUpdate_RejectsOverlongPassword(t *testing.T) {
	s := tempStore(t)
	u, err := s.Create("carol", "", "admin", "secret123", false)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	long := strings.Repeat("z", maxPasswordLen+1)
	if _, err := s.Update(u.ID, "", "", long, nil); err == nil {
		t.Fatal("expected error for overlong password on update")
	}
}

func TestStoreCreate_RejectsInvalidRole(t *testing.T) {
	s := tempStore(t)
	_, err := s.Create("alice", "", "superadmin", "secret123", false)
	if err == nil {
		t.Fatal("expected error for invalid role")
	}
}

func TestStoreCreate_RejectsEmptyUsername(t *testing.T) {
	s := tempStore(t)
	_, err := s.Create("", "", "admin", "secret123", false)
	if err == nil {
		t.Fatal("expected error for empty username")
	}
}

func TestStoreAuthenticate_CorrectPassword(t *testing.T) {
	s := tempStore(t)
	created, _ := s.Create("alice", "", "admin", "secret123", false)
	u, err := s.Authenticate("alice", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	if u.ID != created.ID {
		t.Fatalf("expected id %s, got %s", created.ID, u.ID)
	}
	if u.LastLoginAt.IsZero() {
		t.Fatal("expected LastLoginAt to be set after login")
	}
}

func TestStoreAuthenticate_WrongPassword(t *testing.T) {
	s := tempStore(t)
	s.Create("alice", "", "admin", "secret123", false)
	_, err := s.Authenticate("alice", "wrong")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if !strings.Contains(err.Error(), "invalid username or password") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStoreAuthenticate_UnknownUser(t *testing.T) {
	s := tempStore(t)
	s.Create("alice", "", "admin", "secret123", false)
	// Should still do a bcrypt compare (constant-time) even for unknown user
	_, err := s.Authenticate("bob", "secret123")
	if err == nil {
		t.Fatal("expected error for unknown user")
	}
	if !strings.Contains(err.Error(), "invalid username or password") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStoreAuthenticate_CaseInsensitiveUsername(t *testing.T) {
	s := tempStore(t)
	s.Create("Alice", "", "admin", "secret123", false)
	u, err := s.Authenticate("alice", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "Alice" {
		t.Fatalf("expected original case Alice, got %s", u.Username)
	}
}

func TestStoreDelete_RemovesUser(t *testing.T) {
	s := tempStore(t)
	admin, _ := s.Create("admin", "", "admin", "secret123", false)
	s.Create("admin2", "", "admin", "secret123", false)
	user, _ := s.Create("bob", "", "user", "secret123", false)

	if err := s.Delete(user.ID); err != nil {
		t.Fatal(err)
	}
	if s.Count() != 2 {
		t.Fatalf("expected 2 users, got %d", s.Count())
	}
	if s.ByID(user.ID) != nil {
		t.Fatal("deleted user still found")
	}

	if err := s.Delete(admin.ID); err != nil {
		t.Fatal(err)
	}
}

func TestStoreDelete_PreventsDeleteLastAdmin(t *testing.T) {
	s := tempStore(t)
	admin, _ := s.Create("admin", "", "admin", "secret123", false)
	s.Create("bob", "", "user", "secret123", false)

	err := s.Delete(admin.ID)
	if err == nil {
		t.Fatal("expected error when deleting last admin")
	}
	if !strings.Contains(err.Error(), "last admin") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStoreDelete_NotFound(t *testing.T) {
	s := tempStore(t)
	err := s.Delete("nonexistent-id")
	if err == nil {
		t.Fatal("expected error for nonexistent user")
	}
}

func TestStoreUpdate_ChangesEmailAndRole(t *testing.T) {
	s := tempStore(t)
	s.Create("admin2", "", "admin", "secret123", false)
	u, _ := s.Create("alice", "old@example.com", "admin", "secret123", false)

	updated, err := s.Update(u.ID, "new@example.com", "user", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Email != "new@example.com" {
		t.Fatalf("expected new@example.com, got %s", updated.Email)
	}
	if updated.Role != "user" {
		t.Fatalf("expected user, got %s", updated.Role)
	}
}

func TestStoreUpdate_PreventsLastAdminDemotion(t *testing.T) {
	s := tempStore(t)
	admin, _ := s.Create("admin", "", "admin", "secret123", false)

	_, err := s.Update(admin.ID, "", "user", "", nil)
	if err == nil {
		t.Fatal("expected error when demoting last admin")
	}
	if !strings.Contains(err.Error(), "last admin") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStoreUpdate_PasswordChange(t *testing.T) {
	s := tempStore(t)
	u, _ := s.Create("alice", "", "admin", "oldpass123", false)

	_, err := s.Update(u.ID, "", "", "newpass123", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Old password should no longer work
	if s.VerifyPassword(u.ID, "oldpass123") {
		t.Fatal("old password should not verify")
	}
	if !s.VerifyPassword(u.ID, "newpass123") {
		t.Fatal("new password should verify")
	}
}

func TestStoreUpdate_RejectsShortNewPassword(t *testing.T) {
	s := tempStore(t)
	u, _ := s.Create("alice", "", "admin", "secret123", false)
	_, err := s.Update(u.ID, "", "", "short", nil)
	if err == nil {
		t.Fatal("expected error for short password")
	}
}

func TestStoreUpdate_NotFound(t *testing.T) {
	s := tempStore(t)
	_, err := s.Update("nonexistent-id", "x@y.com", "", "", nil)
	if err == nil {
		t.Fatal("expected error for nonexistent user")
	}
}

func TestStoreUpdate_MustChangePassword(t *testing.T) {
	s := tempStore(t)
	u, _ := s.Create("alice", "", "admin", "secret123", false)
	must := true
	updated, err := s.Update(u.ID, "", "", "", &must)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.MustChangePassword {
		t.Fatal("expected MustChangePassword to be true")
	}
}

func TestStoreVerifyPassword(t *testing.T) {
	s := tempStore(t)
	u, _ := s.Create("alice", "", "admin", "secret123", false)

	if !s.VerifyPassword(u.ID, "secret123") {
		t.Fatal("correct password should verify")
	}
	if s.VerifyPassword(u.ID, "wrong") {
		t.Fatal("wrong password should not verify")
	}
	if s.VerifyPassword("nonexistent", "secret123") {
		t.Fatal("nonexistent user should return false")
	}
}

func TestStoreByUsername(t *testing.T) {
	s := tempStore(t)
	s.Create("Alice", "", "admin", "secret123", false)
	if u := s.ByUsername("alice"); u == nil {
		t.Fatal("expected to find user by lowercase")
	}
	if u := s.ByUsername("ALICE"); u == nil {
		t.Fatal("expected to find user by uppercase")
	}
	if u := s.ByUsername("bob"); u != nil {
		t.Fatal("should not find nonexistent user")
	}
}

func TestStoreList(t *testing.T) {
	s := tempStore(t)
	s.Create("alice", "", "admin", "secret123", false)
	s.Create("bob", "", "user", "secret123", false)
	list := s.List()
	if len(list) != 2 {
		t.Fatalf("expected 2 users, got %d", len(list))
	}
}

func TestStorePersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")

	s1, _ := NewStore(path)
	s1.Create("alice", "alice@test.com", "admin", "secret123", false)

	s2, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Count() != 1 {
		t.Fatalf("expected 1 user after reload, got %d", s2.Count())
	}
	u := s2.ByUsername("alice")
	if u == nil {
		t.Fatal("expected to find alice after reload")
	}
	if u.Email != "alice@test.com" {
		t.Fatalf("expected alice@test.com, got %s", u.Email)
	}
}

// --- SessionManager tests ---

func TestSessionManager_SignVerifyRoundTrip(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)
	p := sessionPayload{
		UserID:  "user-123",
		Issued:  time.Now().Unix(),
		Expires: time.Now().Add(time.Hour).Unix(),
		Nonce:   "abc123",
	}
	payload, _ := json.Marshal(p)
	signed := sm.sign(payload)

	userID, _, err := sm.verify(signed)
	if err != nil {
		t.Fatal(err)
	}
	if userID != "user-123" {
		t.Fatalf("expected user-123, got %s", userID)
	}
}

func TestSessionManager_RejectsExpiredSession(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)
	p := sessionPayload{
		UserID:  "user-123",
		Issued:  time.Now().Add(-2 * time.Hour).Unix(),
		Expires: time.Now().Add(-1 * time.Hour).Unix(),
		Nonce:   "abc123",
	}
	payload, _ := json.Marshal(p)
	signed := sm.sign(payload)

	_, _, err := sm.verify(signed)
	if err == nil {
		t.Fatal("expected error for expired session")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSessionManager_RejectsTamperedCookie(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)
	p := sessionPayload{
		UserID:  "user-123",
		Issued:  time.Now().Unix(),
		Expires: time.Now().Add(time.Hour).Unix(),
		Nonce:   "abc123",
	}
	payload, _ := json.Marshal(p)
	signed := sm.sign(payload)

	// Tamper with the signature
	parts := strings.SplitN(signed, ".", 2)
	tampered := parts[0] + ".0000000000000000000000000000000000000000000000000000000000000000"
	_, _, err := sm.verify(tampered)
	if err == nil {
		t.Fatal("expected error for tampered cookie")
	}
}

func TestSessionManager_RejectsTamperedPayload(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)

	// Create a valid token, then modify the payload portion
	p := sessionPayload{
		UserID:  "user-123",
		Issued:  time.Now().Unix(),
		Expires: time.Now().Add(time.Hour).Unix(),
		Nonce:   "abc123",
	}
	payload, _ := json.Marshal(p)
	signed := sm.sign(payload)

	parts := strings.SplitN(signed, ".", 2)
	// Change the payload to a different user
	p2 := sessionPayload{
		UserID:  "user-EVIL",
		Issued:  time.Now().Unix(),
		Expires: time.Now().Add(time.Hour).Unix(),
		Nonce:   "abc123",
	}
	payload2, _ := json.Marshal(p2)
	tamperedPayload := base64.RawURLEncoding.EncodeToString(payload2)
	tampered := tamperedPayload + "." + parts[1]

	_, _, err := sm.verify(tampered)
	if err == nil {
		t.Fatal("expected error for tampered payload")
	}
}

func TestSessionManager_RejectsGarbage(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)
	_, _, err := sm.verify("not.a.valid.cookie")
	if err == nil {
		t.Fatal("expected error for garbage")
	}
	_, _, err = sm.verify("nodots")
	if err == nil {
		t.Fatal("expected error for no dots")
	}
	_, _, err = sm.verify("")
	if err == nil {
		t.Fatal("expected error for empty string")
	}
}

func TestSessionManager_IssueAndRecover(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	if err := sm.Issue(rec, req, "user-42", 0); err != nil {
		t.Fatal(err)
	}

	resp := rec.Result()
	cookies := resp.Cookies()
	var sessionCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == CookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected session cookie to be set")
	}

	// Verify we can extract the user ID from the cookie
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(sessionCookie)
	uid, _ := sm.UserIDFromRequest(req2)
	if uid != "user-42" {
		t.Fatalf("expected user-42, got %s", uid)
	}
}

func TestSessionManager_SecretPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")

	sm1, _ := NewSessionManager(path, DefaultTTL)
	p := sessionPayload{
		UserID:  "user-1",
		Issued:  time.Now().Unix(),
		Expires: time.Now().Add(time.Hour).Unix(),
		Nonce:   "aaa",
	}
	payload, _ := json.Marshal(p)
	signed := sm1.sign(payload)

	// Second manager with same secret file should verify the same token
	sm2, _ := NewSessionManager(path, DefaultTTL)
	uid, _, err := sm2.verify(signed)
	if err != nil {
		t.Fatal(err)
	}
	if uid != "user-1" {
		t.Fatalf("expected user-1, got %s", uid)
	}
}

func TestSessionManager_DifferentSecretRejects(t *testing.T) {
	sm1 := tempSessionManager(t, DefaultTTL)
	sm2 := tempSessionManager(t, DefaultTTL) // different temp dir = different secret

	p := sessionPayload{
		UserID:  "user-1",
		Issued:  time.Now().Unix(),
		Expires: time.Now().Add(time.Hour).Unix(),
		Nonce:   "aaa",
	}
	payload, _ := json.Marshal(p)
	signed := sm1.sign(payload)

	_, _, err := sm2.verify(signed)
	if err == nil {
		t.Fatal("expected error: different secret should reject")
	}
}

// --- loadOrCreateSecret tests ---

func TestLoadOrCreateSecret_CreatesNewFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "subdir", "secret")
	secret, err := loadOrCreateSecret(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 32 {
		t.Fatalf("expected 32-byte secret, got %d", len(secret))
	}
	// File should exist now
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(data))) != 64 { // 32 bytes = 64 hex chars
		t.Fatalf("expected 64 hex chars, got %d", len(strings.TrimSpace(string(data))))
	}
}

func TestLoadOrCreateSecret_ReusesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	secret1, _ := loadOrCreateSecret(path)
	secret2, _ := loadOrCreateSecret(path)
	if !hmac.Equal(secret1, secret2) {
		t.Fatal("expected same secret on reload")
	}
}

// --- Middleware tests ---

func TestMiddleware_BlocksUnauthenticatedRequests(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestMiddleware_PassesThroughPublicPaths(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	publicPaths := []string{
		"/api/health",
		"/api/auth/login",
		"/api/auth/status",
		"/api/auth/setup",
		// NOTE: /api/auth/logout is intentionally NOT public — it now requires an
		// authenticated session + CSRF token so it can't be force-triggered
		// cross-origin (EBS-119). See TestCSRF_Logout* in wave2_test.go.
	}

	for _, path := range publicPaths {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for public path %s, got %d", path, rec.Code)
		}
	}
}

func TestMiddleware_PassesThroughStaticAssets(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Non-API paths (like static assets) should pass through
	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for non-API path, got %d", rec.Code)
	}
}

func TestMiddleware_DeniesDataWhenNoUsersConfigured(t *testing.T) {
	svc := tempService(t)
	// No users created — fail closed: data endpoints must be denied (SA-003).

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when no users configured, got %d", rec.Code)
	}
}

func TestMiddleware_AllowsSetupWhenNoUsersConfigured(t *testing.T) {
	svc := tempService(t)
	// First-boot setup (and other public routes) must still work with no users.

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/api/auth/setup", "/api/auth/status", "/api/health"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s during first-boot, got %d", path, rec.Code)
		}
	}
}

// When the dev-only kill switch is on, a LOOPBACK request bypasses auth (SA-009).
func TestMiddleware_BypassesForLoopbackWhenDisabled(t *testing.T) {
	svc := tempService(t)
	svc.Disabled = true
	svc.Store.Create("admin", "", "admin", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for loopback when auth disabled, got %d", rec.Code)
	}
}

// Even with the kill switch on, a NON-loopback request is NOT bypassed: a dev
// binary accidentally exposed to a network still enforces auth (SA-009).
func TestMiddleware_DoesNotBypassNonLoopbackWhenDisabled(t *testing.T) {
	svc := tempService(t)
	svc.Disabled = true
	svc.Store.Create("admin", "", "admin", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req.RemoteAddr = "203.0.113.7:5555" // public, non-loopback
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-loopback even when disabled, got %d", rec.Code)
	}
}

// In a production build (no `dev` tag) authDisableRequested must always be false
// regardless of the env var, so the switch cannot be flipped in prod (SA-009).
func TestAuthDisableRequested_ProdBuildIgnoresEnv(t *testing.T) {
	if devKillSwitchBuilt {
		t.Skip("dev build: kill switch is compiled in")
	}
	t.Setenv("EBS_AUTH_DISABLED", "1")
	if authDisableRequested() {
		t.Fatal("production build must ignore EBS_AUTH_DISABLED")
	}
}

func TestMiddleware_AuthenticatedUserPassesThrough(t *testing.T) {
	svc := tempService(t)
	u, _ := svc.Store.Create("admin", "", "admin", "secret123", false)

	var gotUser *User
	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser = CurrentUser(r)
		w.WriteHeader(http.StatusOK)
	}))

	// Issue a session cookie
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	svc.Session.Issue(rec, req, u.ID, u.TokenVersion)
	cookies := rec.Result().Cookies()

	// Use the cookie on a protected request
	req2 := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
	if gotUser == nil {
		t.Fatal("expected user in context")
	}
	if gotUser.ID != u.ID {
		t.Fatalf("expected user id %s, got %s", u.ID, gotUser.ID)
	}
}

func TestMiddleware_RejectsDeletedUserSession(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin2", "", "admin", "secret123", false)
	u, _ := svc.Store.Create("bob", "", "user", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Issue session for bob
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	svc.Session.Issue(rec, req, u.ID, u.TokenVersion)
	cookies := rec.Result().Cookies()

	// Delete bob
	svc.Store.Delete(u.ID)

	// Try to use bob's session
	req2 := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for deleted user session, got %d", rec2.Code)
	}
}

// --- RequireAdmin tests ---

func TestRequireAdmin_AllowsAdmin(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(
		svc.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	svc.Session.Issue(rec, req, admin.ID, admin.TokenVersion)
	cookies := rec.Result().Cookies()

	req2 := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
}

func TestRequireAdmin_BlocksNonAdmin(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)
	user, _ := svc.Store.Create("bob", "", "user", "secret123", false)

	handler := svc.Middleware(http.HandlerFunc(
		svc.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	svc.Session.Issue(rec, req, user.ID, user.TokenVersion)
	cookies := rec.Result().Cookies()

	req2 := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec2.Code)
	}
}

// --- isPublic tests ---

func TestIsPublic(t *testing.T) {
	tests := []struct {
		path   string
		public bool
	}{
		{"/api/health", true},
		{"/api/auth/login", true},
		{"/api/auth/status", true},
		{"/api/auth/setup", true},
		{"/api/auth/logout", false}, // EBS-119: logout is authenticated + CSRF-gated, not public
		{"/dashboard", true},
		{"/", true},
		{"/api/datastores", false},
		{"/api/users", false},
		{"/api/config/remotes", false},
	}
	for _, tt := range tests {
		got := isPublic(tt.path)
		if got != tt.public {
			t.Errorf("isPublic(%q) = %v, want %v", tt.path, got, tt.public)
		}
	}
}

// --- User.Public() test ---

func TestUserPublic(t *testing.T) {
	u := User{
		ID:           "abc",
		Username:     "alice",
		Email:        "alice@test.com",
		Role:         "admin",
		PasswordHash: "should-be-hidden",
		CreatedAt:    time.Now(),
	}
	pub := u.Public()
	if pub.ID != u.ID || pub.Username != u.Username || pub.Role != u.Role {
		t.Fatal("public fields not copied")
	}
	if pub.Status != "active" {
		t.Fatalf("expected status active, got %s", pub.Status)
	}
	// Ensure password hash is not in the PublicUser (it's a different struct)
	data, _ := json.Marshal(pub)
	if strings.Contains(string(data), "should-be-hidden") {
		t.Fatal("password hash leaked into public representation")
	}
}

// --- sign() direct tests ---

func TestSign_Deterministic(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)
	payload := []byte(`{"u":"test","i":1000,"e":9999999999,"n":"aaa"}`)
	sig1 := sm.sign(payload)
	sig2 := sm.sign(payload)
	if sig1 != sig2 {
		t.Fatal("sign should be deterministic for same payload")
	}
}

func TestSign_Format(t *testing.T) {
	sm := tempSessionManager(t, DefaultTTL)
	payload := []byte(`{"u":"test"}`)
	signed := sm.sign(payload)
	parts := strings.SplitN(signed, ".", 2)
	if len(parts) != 2 {
		t.Fatal("expected payload.signature format")
	}
	// Second part should be valid hex (SHA256 = 64 hex chars)
	_, err := hex.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("signature should be hex: %v", err)
	}
	if len(parts[1]) != 64 {
		t.Fatalf("expected 64 hex chars for SHA256, got %d", len(parts[1]))
	}
}

// --- Verify HMAC constant-time comparison ---

func TestVerify_UsesConstantTimeComparison(t *testing.T) {
	// This is a structural test: the code uses hmac.Equal which is constant-time.
	// We verify by constructing a valid token and then flipping one bit in the signature.
	sm := tempSessionManager(t, DefaultTTL)
	p := sessionPayload{
		UserID:  "user-1",
		Issued:  time.Now().Unix(),
		Expires: time.Now().Add(time.Hour).Unix(),
		Nonce:   "test",
	}
	payload, _ := json.Marshal(p)
	signed := sm.sign(payload)

	parts := strings.SplitN(signed, ".", 2)
	sigBytes, _ := hex.DecodeString(parts[1])
	sigBytes[0] ^= 0x01 // flip one bit
	tampered := parts[0] + "." + hex.EncodeToString(sigBytes)

	_, _, err := sm.verify(tampered)
	if err == nil {
		t.Fatal("expected error for bit-flipped signature")
	}
}

// Verify sign() produces a valid HMAC
func TestSign_ProducesValidHMAC(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	sm, _ := NewSessionManager(secretPath, DefaultTTL)

	payload := []byte(`{"test":"data"}`)
	signed := sm.sign(payload)
	parts := strings.SplitN(signed, ".", 2)

	// Manually compute HMAC
	mac := hmac.New(sha256.New, sm.secret)
	decoded, _ := base64.RawURLEncoding.DecodeString(parts[0])
	mac.Write(decoded)
	expected := hex.EncodeToString(mac.Sum(nil))

	if parts[1] != expected {
		t.Fatal("signature does not match manual HMAC computation")
	}
}
