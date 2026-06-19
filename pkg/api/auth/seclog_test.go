package auth

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// captureLog redirects the stdlib logger for the duration of fn and returns
// everything written. The global logger is process-wide, so serialize.
var logMu sync.Mutex

func captureLog(fn func()) string {
	logMu.Lock()
	defer logMu.Unlock()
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

// Each silent enforcement point in the middleware must now emit a greppable
// [SECURITY] event. These assertions are the regression gate for the ENT-1
// detection layer: remove a log call and the matching sub-test goes RED.
func TestMiddleware_EmitsSecurityDenialEvents(t *testing.T) {
	t.Run("unknown_route_default_deny", func(t *testing.T) {
		svc := tempService(t)
		admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
		cookie := cookieFor(t, svc, admin.ID)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/totally-new-endpoint", nil)
			req.AddCookie(cookie)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "authz.unknown_route")
	})

	t.Run("uninitialized_empty_store", func(t *testing.T) {
		svc := tempService(t) // no users -> Count()==0 -> 503
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "authz.uninitialized")
	})

	t.Run("session_forged_unknown_user", func(t *testing.T) {
		svc := tempService(t)
		svc.Store.Create("admin", "", "admin", "secret123", false)
		// Issue a cookie for a user id that does not exist in the store.
		cookie := cookieFor(t, svc, "ghost-user-id")
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
			req.AddCookie(cookie)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "auth.session_forged")
	})

	t.Run("session_revoked_stale_tokenversion", func(t *testing.T) {
		svc := tempService(t)
		user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
		cookie := cookieFor(t, svc, user.ID) // cookie at current TokenVersion
		// Revoke: bump the user's token version so the cookie is now stale.
		svc.Store.BumpTokenVersion(user.ID)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
			req.AddCookie(cookie)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "auth.session_revoked")
	})

	t.Run("csrf_rejected", func(t *testing.T) {
		svc := tempService(t)
		user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
		cookie := cookieFor(t, svc, user.ID)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			// Cookie-auth mutating request with NO csrf token -> rejected.
			req := httptest.NewRequest(http.MethodPost, "/api/datastores", nil)
			req.AddCookie(cookie)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "csrf.rejected")
	})

	t.Run("rbac_denied_admin_route", func(t *testing.T) {
		svc := tempService(t)
		svc.Store.Create("admin", "", "admin", "secret123", false)
		user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
		cookie := cookieFor(t, svc, user.ID)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodPost, "/api/users", nil)
			req.AddCookie(cookie)
			addCSRF(req) // pass CSRF so we hit the RBAC gate
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "authz.rbac_denied")
	})
}

// The honeytoken tripwire must fire a high-severity event when the reserved
// canary name is touched.
func TestHoneytokenTrip_Emits(t *testing.T) {
	out := captureLog(func() {
		req := httptest.NewRequest(http.MethodGet, "/api/datastores/"+CanaryDatastore, nil)
		LogHoneytokenTrip(req, "bob", CanaryDatastore)
	})
	requireSecEvent(t, out, "honeytoken.trip")
	if !strings.Contains(out, "severity=high") {
		t.Errorf("honeytoken event must be high severity, got: %q", out)
	}
}

// TestMiddleware_EmitsUnauthenticatedEvent is the ENT-1 anonymous-recon
// detection gate. An UNauthenticated request to a PROTECTED route is rejected
// at the auth gate (401) before reaching any of the authenticated-denial paths,
// so the attempt used to be entirely silent. It must now emit
// "auth.unauthenticated". Conversely, an anonymous request to a PUBLIC route, or
// to a self-service auth-probe path the SPA polls pre-login, must emit NOTHING —
// otherwise every pre-login dashboard load spams a [SECURITY] line.
//
// SABOTAGE: delete the logSecurityDenial call in middleware.go's userID=="" branch
// and the "protected_route" sub-test goes RED; restore it and it goes GREEN.
func TestMiddleware_EmitsUnauthenticatedEvent(t *testing.T) {
	// Protected routes (accessUser / accessAdmin) probed by an anon caller: MUST emit.
	protected := []struct{ method, path string }{
		{http.MethodGet, "/api/users"},        // accessAdmin
		{http.MethodGet, "/api/config/system"},// accessAdmin
		{http.MethodGet, "/api/node/info"},    // accessAdmin
		{http.MethodPost, "/api/shell/open"},  // accessAdmin
		{http.MethodGet, "/api/datastores"},   // accessUser
		{http.MethodGet, "/api/reader/store/x/y/z/f"}, // accessUser
		{http.MethodGet, "/api/backup/list"},  // accessUser
	}
	for _, tc := range protected {
		tc := tc
		t.Run("protected_route "+tc.method+" "+tc.path, func(t *testing.T) {
			svc := tempService(t)
			svc.Store.Create("admin", "", "admin", "secret123", false) // store initialized
			handler := svc.Middleware(okHandler())
			out := captureLog(func() {
				// No cookie, no bearer -> anonymous.
				req := httptest.NewRequest(tc.method, tc.path, nil)
				handler.ServeHTTP(httptest.NewRecorder(), req)
			})
			requireSecEvent(t, out, "auth.unauthenticated")
		})
	}

	// Public routes + self-service auth-probe paths: anon 401/200 is normal — MUST be silent.
	quiet := []struct{ method, path string }{
		{http.MethodGet, "/api/health"},      // accessPublic
		{http.MethodPost, "/api/auth/login"}, // accessPublic
		{http.MethodGet, "/api/auth/status"}, // accessPublic
		{http.MethodGet, "/api/auth/me"},     // accessUser but SPA polls it pre-login -> excluded
		{http.MethodPost, "/api/auth/logout"},// accessUser but stale-cookie logout -> excluded
	}
	for _, tc := range quiet {
		tc := tc
		t.Run("silent_route "+tc.method+" "+tc.path, func(t *testing.T) {
			svc := tempService(t)
			svc.Store.Create("admin", "", "admin", "secret123", false)
			handler := svc.Middleware(okHandler())
			out := captureLog(func() {
				req := httptest.NewRequest(tc.method, tc.path, nil)
				handler.ServeHTTP(httptest.NewRecorder(), req)
			})
			if strings.Contains(out, "auth.unauthenticated") {
				t.Fatalf("expected NO auth.unauthenticated event for %s %s (pre-login noise), got:\n%s",
					tc.method, tc.path, out)
			}
		})
	}
}

// TestMiddleware_EmitsSessionInvalidEvent is the EBS-122 / T1606 regression gate.
// A request carrying a PRESENT-but-invalid session cookie (tampered HMAC, malformed
// payload, or expired) used to be indistinguishable from a no-cookie anonymous hit:
// UserIDFromRequest returned "" for both, and the middleware emitted at most
// auth.unauthenticated (and NOTHING at all on the auth-probe paths). A forged or
// replayed cookie is never legitimate traffic and must now emit a DISTINCT
// auth.session_invalid event — even on the auth-probe paths the SPA polls (those
// fire only with NO cookie).
//
// SABOTAGE: remove the InspectRequestCookie branch in middleware.go's userID==""
// path and the bad-cookie sub-tests go RED (they fall back to auth.unauthenticated,
// or to silence on the probe paths); restore it and they go GREEN.
func TestMiddleware_EmitsSessionInvalidEvent(t *testing.T) {
	// A tampered/garbage cookie on a protected route must emit auth.session_invalid,
	// NOT auth.unauthenticated (the present-cookie path takes precedence).
	t.Run("tampered_cookie_protected_route", func(t *testing.T) {
		svc := tempService(t)
		svc.Store.Create("admin", "", "admin", "secret123", false)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
			req.AddCookie(&http.Cookie{Name: CookieName, Value: "not-a-valid-signed-cookie.deadbeef"})
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "auth.session_invalid")
		if strings.Contains(out, "auth.unauthenticated") {
			t.Fatalf("a present-but-bad cookie must emit session_invalid, not unauthenticated:\n%s", out)
		}
	})

	// A cookie whose HMAC was flipped (good structure, wrong signature) is the
	// classic forgery: it must trip session_invalid.
	t.Run("forged_hmac_cookie", func(t *testing.T) {
		svc := tempService(t)
		user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
		good := cookieFor(t, svc, user.ID)
		forged := *good
		// Flip the last character of the signature so the HMAC no longer verifies.
		b := []byte(forged.Value)
		if b[len(b)-1] == 'a' {
			b[len(b)-1] = 'b'
		} else {
			b[len(b)-1] = 'a'
		}
		forged.Value = string(b)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
			req.AddCookie(&forged)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "auth.session_invalid")
	})

	// A bad cookie even on an auth-probe path (which suppresses auth.unauthenticated)
	// must STILL emit session_invalid — a forged cookie is not pre-login noise.
	t.Run("bad_cookie_on_auth_probe_path", func(t *testing.T) {
		svc := tempService(t)
		svc.Store.Create("admin", "", "admin", "secret123", false)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
			req.AddCookie(&http.Cookie{Name: CookieName, Value: "garbage.cookie"})
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		requireSecEvent(t, out, "auth.session_invalid")
	})

	// A genuinely anonymous request (NO cookie) must NOT emit session_invalid — it
	// stays on the auth.unauthenticated path. Guards against over-firing.
	t.Run("no_cookie_is_not_session_invalid", func(t *testing.T) {
		svc := tempService(t)
		svc.Store.Create("admin", "", "admin", "secret123", false)
		handler := svc.Middleware(okHandler())
		out := captureLog(func() {
			req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
			handler.ServeHTTP(httptest.NewRecorder(), req)
		})
		if strings.Contains(out, "auth.session_invalid") {
			t.Fatalf("a no-cookie request must NOT emit session_invalid:\n%s", out)
		}
		requireSecEvent(t, out, "auth.unauthenticated")
	})
}

func requireSecEvent(t *testing.T, out, event string) {
	t.Helper()
	if !strings.Contains(out, "[SECURITY]") {
		t.Fatalf("expected a [SECURITY] line, got none.\nlog:\n%s", out)
	}
	if !strings.Contains(out, event) {
		t.Fatalf("expected [SECURITY] event %q, got:\n%s", event, out)
	}
}
