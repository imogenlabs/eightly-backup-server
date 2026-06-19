package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// --- SA-011: CSRF ---

// A cookie-authenticated mutating request without a CSRF token is rejected.
func TestCSRF_CookieMutationWithoutTokenRejected(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, admin.ID)

	handler := svc.Middleware(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/api/datastores", nil)
	req.AddCookie(cookie) // session cookie but NO csrf cookie/header
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cookie mutation without CSRF, got %d", rec.Code)
	}
}

// A cookie-authenticated mutating request with a matching double-submit token
// passes the CSRF gate (and then the RBAC check).
func TestCSRF_CookieMutationWithMatchingTokenAllowed(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, admin.ID)

	handler := svc.Middleware(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/api/datastores", nil)
	req.AddCookie(cookie)
	addCSRF(req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for cookie mutation with matching CSRF, got %d", rec.Code)
	}
}

// EBS-119: logout must be CSRF-protected. It used to be classified accessPublic,
// which short-circuits the middleware before the CSRF gate, so a cross-origin
// page could force-log-out an authenticated victim (a POST with the victim's
// session cookie auto-attached, no CSRF token). Logout now lives on the user
// tier and runs the double-submit gate.
func TestCSRF_LogoutWithoutTokenRejected(t *testing.T) {
	svc := tempService(t)
	user, _ := svc.Store.Create("victim", "", "user", "secret123", false)
	cookie := cookieFor(t, svc, user.ID)

	handler := svc.Middleware(okHandler())

	// Cross-origin forced logout: authenticated session cookie, NO CSRF token.
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for logout without CSRF token, got %d", rec.Code)
	}
}

// A legitimate same-origin logout (session cookie + matching double-submit
// token) still passes the gate, so the fix doesn't break real logout.
func TestCSRF_LogoutWithMatchingTokenAllowed(t *testing.T) {
	svc := tempService(t)
	user, _ := svc.Store.Create("victim", "", "user", "secret123", false)
	cookie := cookieFor(t, svc, user.ID)

	handler := svc.Middleware(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(cookie)
	addCSRF(req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for logout with matching CSRF token, got %d", rec.Code)
	}
}

// A mismatched header/cookie pair is rejected.
func TestCSRF_MismatchedTokenRejected(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, admin.ID)

	handler := svc.Middleware(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/api/datastores", nil)
	req.AddCookie(cookie)
	req.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "aaa"})
	req.Header.Set(CSRFHeader, "bbb")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched CSRF, got %d", rec.Code)
	}
}

// Bearer-token mutations are NOT subject to CSRF (only cookie sessions are).
func TestCSRF_BearerMutationUnaffected(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	svc.TokenVerifier = func(bearer string) (string, string, bool) {
		if bearer == "tok-admin" {
			return admin.ID, "admin", true
		}
		return "", "", false
	}

	handler := svc.Middleware(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/api/datastores", nil)
	req.Header.Set("Authorization", "Bearer tok-admin") // no CSRF token at all
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for bearer mutation without CSRF, got %d", rec.Code)
	}
}

// GET requests never require CSRF.
func TestCSRF_SafeMethodExempt(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, admin.ID)

	handler := svc.Middleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET without CSRF, got %d", rec.Code)
	}
}

// --- SA-018: revocable sessions ---

// After logout the user's prior cookie no longer authenticates (revoked).
func TestRevocation_LogoutInvalidatesCookie(t *testing.T) {
	svc := tempService(t)
	u, _ := svc.Store.Create("bob", "", "user", "secret123", false)
	svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, u.ID)

	handler := svc.Middleware(okHandler())

	// Cookie works first.
	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-logout: expected 200, got %d", rec.Code)
	}

	// Log out (bumps the token version).
	lrec := httptest.NewRecorder()
	lreq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	lreq.AddCookie(cookie)
	svc.handleLogout(lrec, lreq)

	// The same cookie must now be rejected as revoked.
	req2 := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req2.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("post-logout: expected 401 (revoked), got %d", rec2.Code)
	}
}

// A password change invalidates pre-change cookies.
func TestRevocation_PasswordChangeInvalidatesOldCookies(t *testing.T) {
	svc := tempService(t)
	u, _ := svc.Store.Create("bob", "", "user", "oldpass123", false)
	svc.Store.Create("admin", "", "admin", "secret123", false)
	oldCookie := cookieFor(t, svc, u.ID)

	if _, err := svc.Store.Update(u.ID, "", "", "newpass123", nil); err != nil {
		t.Fatal(err)
	}

	handler := svc.Middleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req.AddCookie(oldCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after password change, got %d", rec.Code)
	}
}

// A role change invalidates pre-change cookies.
func TestRevocation_RoleChangeInvalidatesOldCookies(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)
	u, _ := svc.Store.Create("bob", "", "user", "secret123", false)
	oldCookie := cookieFor(t, svc, u.ID)

	if _, err := svc.Store.Update(u.ID, "", "admin", "", nil); err != nil {
		t.Fatal(err)
	}

	handler := svc.Middleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req.AddCookie(oldCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after role change, got %d", rec.Code)
	}
}

func TestStore_BumpTokenVersion(t *testing.T) {
	s := tempStore(t)
	u, _ := s.Create("alice", "", "admin", "secret123", false)
	if s.TokenVersionOf(u.ID) != 0 {
		t.Fatal("expected initial version 0")
	}
	v, err := s.BumpTokenVersion(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v != 1 || s.TokenVersionOf(u.ID) != 1 {
		t.Fatalf("expected version 1, got %d / %d", v, s.TokenVersionOf(u.ID))
	}
	if _, err := s.BumpTokenVersion("nope"); err == nil {
		t.Fatal("expected error for unknown user")
	}
}

// --- SA-019: node introspection is admin-only ---

func TestNodeIntrospection_NonAdminForbidden(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)
	user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
	cookie := cookieFor(t, svc, user.ID)

	handler := svc.Middleware(okHandler())

	for _, path := range []string{
		"/api/node/status",
		"/api/node/disks",
		"/api/node/directories",
		"/api/node/zfs/pools",
		"/api/node/zfs/datasets",
		"/api/node/notes",
		"/api/node/chunk-stats",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET %s: expected 403 for non-admin, got %d", path, rec.Code)
		}
	}
}

func TestNodeIntrospection_AdminAllowed(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, admin.ID)

	handler := svc.Middleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/api/node/status", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /api/node/status: expected 200, got %d", rec.Code)
	}
}

// --- SA-017: login rate limiting ---

func TestLoginLimiter_LocksAfterThreshold(t *testing.T) {
	l := newLoginLimiter()
	base := time.Now()
	l.now = func() time.Time { return base }

	ip, user := "10.0.0.1", "bob"
	for i := 0; i < lockoutThreshold; i++ {
		if _, ok := l.allow(ip, user); !ok {
			t.Fatalf("attempt %d should be allowed before lockout", i)
		}
		l.recordFailure(ip, user)
	}
	if _, ok := l.allow(ip, user); ok {
		t.Fatal("expected lockout after threshold failures")
	}
}

func TestLoginLimiter_SuccessClearsCounter(t *testing.T) {
	l := newLoginLimiter()
	ip, user := "10.0.0.2", "carol"
	for i := 0; i < lockoutThreshold-1; i++ {
		l.recordFailure(ip, user)
	}
	l.recordSuccess(ip, user)
	// After clearing, a fresh burst up to threshold-1 must still be allowed.
	for i := 0; i < lockoutThreshold-1; i++ {
		if _, ok := l.allow(ip, user); !ok {
			t.Fatalf("attempt %d should be allowed after success reset", i)
		}
		l.recordFailure(ip, user)
	}
}

func TestLoginLimiter_LockoutExpires(t *testing.T) {
	l := newLoginLimiter()
	cur := time.Now()
	l.now = func() time.Time { return cur }

	ip, user := "10.0.0.3", "dave"
	for i := 0; i < lockoutThreshold; i++ {
		l.recordFailure(ip, user)
	}
	if _, ok := l.allow(ip, user); ok {
		t.Fatal("expected lockout")
	}
	// Advance past the base lockout window.
	cur = cur.Add(baseLockout + time.Second)
	if _, ok := l.allow(ip, user); !ok {
		t.Fatal("expected lockout to expire after the window")
	}
}

// TestLoginLimiter_EmitsSubThresholdFailedLogin is the EBS-123 / T1078 regression
// gate. Before this fix recordFailure only logged at the burst (10) and lockout (5)
// floors, so a single failed login — or low-and-slow stuffing that never crosses a
// floor — was invisible. Every failed attempt must now emit a low-severity
// [SECURITY] auth.login_failed line carrying the IP/username, BELOW the lockout
// threshold.
//
// SABOTAGE: delete the auth.login_failed log.Printf in loginlimit.go:bump and this
// goes RED (a single failure logs nothing); restore it and it goes GREEN.
func TestLoginLimiter_EmitsSubThresholdFailedLogin(t *testing.T) {
	t.Run("single_failure_below_threshold", func(t *testing.T) {
		l := newLoginLimiter()
		base := time.Now()
		l.now = func() time.Time { return base }
		out := captureLog(func() {
			l.recordFailure("203.0.113.7", "bob") // ONE failure, far below lockoutThreshold
		})
		if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "auth.login_failed") {
			t.Fatalf("a single failed login must emit auth.login_failed, got:\n%s", out)
		}
		if !strings.Contains(out, "severity=low") {
			t.Fatalf("auth.login_failed must be low severity, got:\n%s", out)
		}
		// Both the IP key and the username key must be represented (bump runs once
		// per key), so an analyst can correlate by either.
		if !strings.Contains(out, `ip="203.0.113.7"`) || !strings.Contains(out, `user="bob"`) {
			t.Fatalf("auth.login_failed must carry IP and username, got:\n%s", out)
		}
		// It must NOT have escalated to the loud burst/lockout lines on attempt 1.
		if strings.Contains(out, "brute-force suspected") || strings.Contains(out, "locked out") {
			t.Fatalf("single failure must not trip burst/lockout lines, got:\n%s", out)
		}
	})

	// Rapid repeats are rate-limited: the first failure logs, the immediate next
	// few (within failLogInterval) do not flood — but the streak still advances to
	// the loud lockout line. This keeps the journal readable under a spray.
	t.Run("rate_limited_under_flood", func(t *testing.T) {
		l := newLoginLimiter()
		base := time.Now()
		l.now = func() time.Time { return base } // time frozen -> all within failLogInterval
		out := captureLog(func() {
			for i := 0; i < 3; i++ {
				l.recordFailure("203.0.113.8", "carol")
			}
		})
		// 3 failures * 2 keys = 6 bumps, but with time frozen only the FIRST bump of
		// each key emits a login_failed line -> exactly 2 auth.login_failed lines.
		if got := strings.Count(out, "auth.login_failed"); got != 2 {
			t.Fatalf("expected 2 rate-limited auth.login_failed lines (one per key), got %d:\n%s", got, out)
		}
	})
}

// The login handler returns 429 once the limiter is tripped.
func TestHandleLogin_ThrottlesAfterRepeatedFailures(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("bob", "", "user", "secret123", false)

	body := `{"username":"bob","password":"wrong"}`
	var lastCode int
	for i := 0; i < lockoutThreshold+1; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
		req.RemoteAddr = "198.51.100.9:1111"
		rec := httptest.NewRecorder()
		svc.handleLogin(rec, req)
		lastCode = rec.Code
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated bad logins, got %d", lastCode)
	}
}

func TestClientIP_PrefersXFF(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = "10.0.0.5:9999"
	req.Header.Set("X-Forwarded-For", "203.0.113.4, 10.0.0.1")
	if got := clientIP(req); got != "203.0.113.4" {
		t.Fatalf("expected left-most XFF, got %q", got)
	}
	req2 := httptest.NewRequest(http.MethodPost, "/", nil)
	req2.RemoteAddr = "10.0.0.5:9999"
	if got := clientIP(req2); got != "10.0.0.5" {
		t.Fatalf("expected peer IP, got %q", got)
	}
}
