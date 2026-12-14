package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// cookieFor issues a session cookie for the given user and returns it. The
// user's current token version is embedded so the cookie passes the revocation
// check (SA-018).
func cookieFor(t *testing.T, svc *Service, userID string) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if err := svc.Session.Issue(rec, req, userID, svc.Store.TokenVersionOf(userID)); err != nil {
		t.Fatal(err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			return c
		}
	}
	t.Fatal("no session cookie issued")
	return nil
}

// addCSRF attaches a matching CSRF cookie + header to a cookie-authenticated
// mutating request so it passes the CSRF gate (SA-011). Use for tests that want
// to exercise RBAC on POST/PUT/DELETE routes.
func addCSRF(req *http.Request) {
	const tok = "test-csrf-token"
	req.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: tok})
	req.Header.Set(CSRFHeader, tok)
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

// --- SA-001: per-endpoint RBAC ---

func TestMiddleware_NonAdminDeniedOnAdminRoutes(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)
	user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
	cookie := cookieFor(t, svc, user.ID)

	handler := svc.Middleware(okHandler())

	adminRoutes := []struct {
		method, path string
	}{
		{http.MethodPost, "/api/config/acl/tokens"},
		{http.MethodPost, "/api/config/acl/permissions"},
		{http.MethodPost, "/api/agents/enroll-tokens"},
		{http.MethodPost, "/api/config/certificates"},
		{http.MethodPost, "/api/config/remotes"},
		{http.MethodPost, "/api/datastores"},                            // create
		{http.MethodDelete, "/api/datastores/foo"},                      // delete
		{http.MethodPost, "/api/datastores/foo/gc"},                     // maintenance
		{http.MethodPost, "/api/datastores/foo/recovery-key/challenge"}, // recovery key challenge
		{http.MethodPost, "/api/datastores/foo/recovery-key/confirm"},   // recovery key confirm
		{http.MethodPost, "/api/node/notes"},                            // node write
		{http.MethodPost, "/api/users"},                                 // user mgmt
	}
	for _, rt := range adminRoutes {
		req := httptest.NewRequest(rt.method, rt.path, nil)
		req.AddCookie(cookie)
		addCSRF(req) // pass the CSRF gate so we're testing RBAC, not CSRF
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: expected 403 for non-admin, got %d", rt.method, rt.path, rec.Code)
		}
	}
}

func TestMiddleware_AdminAllowedOnAdminRoutes(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, admin.ID)

	handler := svc.Middleware(okHandler())

	for _, path := range []string{
		"/api/config/acl/tokens",
		"/api/agents/enroll-tokens",
		"/api/datastores", // POST create
	} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.AddCookie(cookie)
		addCSRF(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("POST %s: expected 200 for admin, got %d", path, rec.Code)
		}
	}
}

func TestMiddleware_UnknownAPIRouteDefaultDeny(t *testing.T) {
	svc := tempService(t)
	admin, _ := svc.Store.Create("admin", "", "admin", "secret123", false)
	cookie := cookieFor(t, svc, admin.ID)

	handler := svc.Middleware(okHandler())

	// An /api/ route with no policy entry must fail closed even for an admin.
	req := httptest.NewRequest(http.MethodGet, "/api/totally-new-endpoint", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown /api/ route, got %d", rec.Code)
	}
}

func TestMiddleware_NonAdminAllowedOnUserRoutes(t *testing.T) {
	svc := tempService(t)
	svc.Store.Create("admin", "", "admin", "secret123", false)
	user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
	cookie := cookieFor(t, svc, user.ID)

	handler := svc.Middleware(okHandler())

	for _, path := range []string{"/api/datastores", "/api/auth/me", "/api/reader/somestore/vm/1/ts"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: expected 200 for authenticated user, got %d", path, rec.Code)
		}
	}
}

// --- SA-001: API token role clamp ---

func TestMiddleware_TokenRoleCannotExceedAdmin(t *testing.T) {
	svc := tempService(t)
	user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
	svc.Store.Create("admin", "", "admin", "secret123", false)

	// A bearer token stamped role:user owned by bob (a role:user). Even if a
	// caller tried to forge role:admin, the verifier returns the stamped role
	// and the middleware clamps it to the owner's live role.
	svc.TokenVerifier = func(bearer string) (string, string, bool) {
		if bearer == "tok-user" {
			return user.ID, "user", true
		}
		if bearer == "tok-forged-admin" {
			// Pretend the token claims admin but its owner is only a user.
			return user.ID, "admin", true
		}
		return "", "", false
	}

	handler := svc.Middleware(okHandler())

	for _, bearer := range []string{"tok-user", "tok-forged-admin"} {
		req := httptest.NewRequest(http.MethodPost, "/api/config/acl/tokens", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("bearer %s on admin route: expected 403, got %d", bearer, rec.Code)
		}
	}

	// The same user token may still reach a user-level route.
	req := httptest.NewRequest(http.MethodGet, "/api/datastores", nil)
	req.Header.Set("Authorization", "Bearer tok-user")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("user token on user route: expected 200, got %d", rec.Code)
	}
}

func TestClampRole(t *testing.T) {
	cases := []struct {
		token, owner, want string
	}{
		{"admin", "admin", "admin"},
		{"user", "admin", "user"},
		{"admin", "user", "user"}, // token cannot out-rank owner
		{"user", "user", "user"},
		{"", "admin", "user"}, // empty token role defaults to user
		{"bogus", "admin", "user"},
	}
	for _, c := range cases {
		if got := clampRole(c.token, c.owner); got != c.want {
			t.Errorf("clampRole(%q,%q)=%q want %q", c.token, c.owner, got, c.want)
		}
	}
}

func TestRequiredAccess_Table(t *testing.T) {
	cases := []struct {
		method, path string
		want         access
		matched      bool
	}{
		{"GET", "/api/datastores", accessUser, true},
		{"POST", "/api/datastores", accessAdmin, true},
		{"GET", "/api/datastores/probe", accessAdmin, true},
		{"GET", "/api/datastores/foo", accessUser, true},
		{"GET", "/api/datastores/foo/status", accessUser, true},
		{"POST", "/api/datastores/foo/gc", accessAdmin, true},
		{"DELETE", "/api/datastores/foo", accessAdmin, true},
		{"GET", "/api/node/status", accessAdmin, true}, // node introspection is admin-only (SA-019)
		{"PUT", "/api/node/notes", accessAdmin, true},
		{"POST", "/api/config/acl/tokens", accessAdmin, true},
		{"POST", "/api/agents/enroll-tokens", accessAdmin, true},
		{"POST", "/api/agents/enroll", accessPublic, true},
		{"GET", "/api/reader/s/vm/1/ts", accessUser, true},
		{"GET", "/api/health", accessPublic, true},
		{"GET", "/api/auth/setup", accessPublic, true},
		{"GET", "/dashboard", accessPublic, true},
		{"GET", "/api/brand-new-route", accessUnknown, false},
	}
	for _, c := range cases {
		got, matched := requiredAccess(c.method, c.path)
		if got != c.want || matched != c.matched {
			t.Errorf("requiredAccess(%s,%s)=(%d,%v) want (%d,%v)", c.method, c.path, got, matched, c.want, c.matched)
		}
	}
}

func TestRequiredAccess_ChecksRoutes(t *testing.T) {
	cases := []struct {
		method, path string
		want         access
		matched      bool
	}{
		{http.MethodGet, "/api/checks/mystore", accessUser, true},
		{http.MethodPost, "/api/checks/mystore/host/box1/2026-04-01T00:00:00Z", accessUser, true},
		{http.MethodDelete, "/api/checks/mystore", accessUnknown, false},
		{http.MethodPut, "/api/checks/mystore", accessUnknown, false},
		{http.MethodGet, "/api/readiness/mystore", accessUser, true},
		{http.MethodPost, "/api/readiness/mystore", accessUnknown, false},
		{http.MethodDelete, "/api/readiness/mystore", accessUnknown, false},
		{http.MethodPut, "/api/readiness/mystore", accessUnknown, false},
		{http.MethodPost, "/api/datastores/mystore/recovery-key/challenge", accessAdmin, true},
		{http.MethodPost, "/api/datastores/mystore/recovery-key/confirm", accessAdmin, true},
	}
	for _, c := range cases {
		got, matched := requiredAccess(c.method, c.path)
		if got != c.want || matched != c.matched {
			t.Errorf("requiredAccess(%s,%s)=(%d,%v) want (%d,%v)", c.method, c.path, got, matched, c.want, c.matched)
		}
	}
}

func TestMiddleware_TokenNameContext(t *testing.T) {
	svc := tempService(t)
	user, _ := svc.Store.Create("bob", "", "user", "secret123", false)
	cookie := cookieFor(t, svc, user.ID)

	svc.TokenInfoVerifier = func(bearer string) (string, string, string, bool) {
		if bearer == "agent-tok" {
			return user.ID, "user", "agent-laptop", true
		}
		return "", "", "", false
	}

	var gotTokenName string
	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTokenName = CurrentTokenName(r)
		w.WriteHeader(http.StatusOK)
	}))

	// Bearer token populates CurrentTokenName.
	req := httptest.NewRequest(http.MethodPost, "/api/checks/s/host/laptop/ts", nil)
	req.Header.Set("Authorization", "Bearer agent-tok")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer request: expected 200, got %d", rec.Code)
	}
	if gotTokenName != "agent-laptop" {
		t.Fatalf("CurrentTokenName = %q, want %q", gotTokenName, "agent-laptop")
	}

	// Browser cookie session leaves CurrentTokenName empty, even if an
	// Authorization header is also attached.
	gotTokenName = "sentinel"
	req2 := httptest.NewRequest(http.MethodGet, "/api/checks/s", nil)
	req2.AddCookie(cookie)
	req2.Header.Set("Authorization", "Bearer agent-tok")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("cookie request: expected 200, got %d", rec2.Code)
	}
	if gotTokenName != "" {
		t.Fatalf("cookie session CurrentTokenName = %q, want empty", gotTokenName)
	}
}
