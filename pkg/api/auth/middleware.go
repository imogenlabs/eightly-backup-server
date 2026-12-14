package auth

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
)

type ctxKey string

const (
	currentUserKey      ctxKey = "ebs.currentUser"
	currentTokenNameKey ctxKey = "ebs.currentTokenName"
)

type Service struct {
	Store   *Store
	Session *SessionManager

	// Disabled, when true, bypasses authentication. It is ONLY ever set in
	// binaries compiled with the `dev` build tag (production builds compile the
	// switch out entirely), and even then the bypass applies to loopback
	// requests only — see the Middleware. (SA-009)
	Disabled bool

	// TokenVerifier, if set, resolves an "Authorization: Bearer <token>"
	// credential to a user ID and the role the token grants. Used for
	// programmatic/inter-server access (e.g. sync pulls, agents) alongside the
	// cookie session. The role is clamped to the live owner's role in the
	// middleware so a token can never out-rank its owner (SA-001). Optional.
	TokenVerifier func(bearer string) (userID, role string, ok bool)

	// TokenInfoVerifier, if set, resolves an "Authorization: Bearer <token>"
	// credential to a user ID, stamped role, and API token name. Takes
	// precedence over TokenVerifier when set, and exposes the token name via
	// CurrentTokenName(r) for bearer-authenticated requests only.
	TokenInfoVerifier func(bearer string) (userID, role, tokenName string, ok bool)

	// loginLimiter throttles failed logins per IP and per username (SA-017).
	loginLimiter *loginLimiter

	// setupMu keeps the first-account check and creation together.
	setupMu sync.Mutex
}

func NewService(usersPath, secretPath string) (*Service, error) {
	store, err := NewStore(usersPath)
	if err != nil {
		return nil, err
	}
	sess, err := NewSessionManager(secretPath, 0)
	if err != nil {
		return nil, err
	}
	return &Service{
		Store:        store,
		Session:      sess,
		Disabled:     authDisableRequested(),
		loginLimiter: newLoginLimiter(),
	}, nil
}

// isPublic reports whether a path requires no authentication. It defers to the
// central authorization policy so the public list has a single source of truth.
func isPublic(path string) bool {
	level, ok := requiredAccess("", path)
	return ok && level == accessPublic
}

// authProbePaths are protected (accessUser) self-service endpoints that the
// browser SPA legitimately calls while UNauthenticated as part of normal
// session discovery — the dashboard polls /api/auth/me on every pre-login load,
// and a stale-cookie tab may fire /api/auth/logout. These return 401 for an
// anonymous caller (correct), but an anonymous 401 on them is ordinary, expected
// traffic, not recon. They are excluded from the anon-denial [SECURITY] event so
// legitimate pre-login page loads produce zero security-log noise. (ENT-1)
var authProbePaths = map[string]struct{}{
	"/api/auth/me":     {},
	"/api/auth/logout": {},
}

// isAuthProbePath reports whether path is a self-service auth-probe endpoint the
// SPA hits while logged out (see authProbePaths).
func isAuthProbePath(path string) bool {
	_, ok := authProbePaths[path]
	return ok
}

func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.bypassAllowed(r) {
			next.ServeHTTP(w, r)
			return
		}

		level, matched := requiredAccess(r.Method, r.URL.Path)

		// Default-DENY: any /api/ route with no policy entry fails closed so
		// new endpoints can never ship role-blind (SA-001).
		if !matched {
			logSecurityDenial(r, "authz.unknown_route", anonOrUser(s, r), "no access policy for route (default-deny)")
			writeJSONErr(w, http.StatusForbidden, "forbidden: no access policy for this route")
			return
		}

		if level == accessPublic {
			next.ServeHTTP(w, r)
			return
		}

		// Fail closed when no users are configured: allow only the public
		// first-boot setup flow (and health, which is already public). Every
		// other endpoint — data, config, shell — is denied until an admin
		// exists (SA-003).
		if s.Store.Count() == 0 {
			logSecurityDenial(r, "authz.uninitialized", "anon", "no users configured; endpoint denied until first-boot setup")
			writeJSONErr(w, http.StatusServiceUnavailable, "server not initialized: complete first-boot setup")
			return
		}

		userID, cookieVer := s.Session.UserIDFromRequest(r)
		tokenRole := ""
		tokenName := ""
		usingToken := false
		if userID == "" {
			if bearer := bearerToken(r); bearer != "" {
				if s.TokenInfoVerifier != nil {
					if uid, role, name, ok := s.TokenInfoVerifier(bearer); ok {
						userID = uid
						tokenRole = role
						tokenName = name
						usingToken = true
					}
				} else if s.TokenVerifier != nil {
					if uid, role, ok := s.TokenVerifier(bearer); ok {
						userID = uid
						tokenRole = role
						usingToken = true
					}
				}
			}
		}
		if userID == "" {
			// Distinguish a PRESENT-but-invalid session cookie from a genuinely
			// anonymous (no-cookie) request. A cookie that fails verification —
			// tampered HMAC signature, malformed payload, or an expired/replayed
			// one — is the T1606 session-forgery/replay signal and must NOT be
			// folded into the ordinary anonymous path (it was previously silent:
			// UserIDFromRequest returned "" for both cases). A bad cookie is never
			// legitimate traffic, so it is logged even on the auth-probe paths the
			// SPA polls pre-login (those fire only with NO cookie). (EBS-122)
			if present, _ := s.Session.InspectRequestCookie(r); present {
				logSecurityDenial(r, "auth.session_invalid", "anon",
					"present session cookie failed verification (bad signature, malformed, or expired)")
				writeJSONErr(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			// Anonymous request to a route that REQUIRES auth (level is
			// accessUser/accessAdmin here — accessPublic short-circuited above).
			// This is the most common recon class (A1): an unauthenticated
			// attacker probing protected surface (/api/users, /api/config,
			// /api/node, /api/reader, /api/datastores, /api/shell, ...) is
			// rejected at the gate BEFORE reaching any of the instrumented
			// authenticated-denial paths, so the attempt was previously silent.
			// Emit a greppable [SECURITY] event so anon probing is visible.
			//
			// Self-service auth-probe paths (/api/auth/me, /api/auth/logout) are
			// excluded: the SPA polls /api/auth/me on every pre-login page load
			// to discover session state, so logging them would fire a [SECURITY]
			// line on ordinary unauthenticated dashboard visits (pure noise).
			if !isAuthProbePath(r.URL.Path) {
				logSecurityDenial(r, "auth.unauthenticated", "anon",
					"unauthenticated request to protected route required="+levelName(level))
			}
			writeJSONErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		u := s.Store.ByID(userID)
		if u == nil {
			logSecurityDenial(r, "auth.session_forged", userID, "session refers to unknown user")
			writeJSONErr(w, http.StatusUnauthorized, "session refers to unknown user")
			return
		}

		// Revocation check (cookie sessions only): a cookie carries the token
		// version that was current when it was issued. If the user's version has
		// since been bumped (logout, password change, role change, delete) the
		// cookie is stale and rejected. Bearer tokens are independently lifecycle-
		// managed by the API-token store, so they skip this check. (SA-018)
		if !usingToken && cookieVer != u.TokenVersion {
			logSecurityDenial(r, "auth.session_revoked", u.ID, "stale TokenVersion; revoked-cookie replay")
			writeJSONErr(w, http.StatusUnauthorized, "session revoked")
			return
		}

		// CSRF defense for cookie sessions only (SA-011). Bearer-token callers
		// (agents, inter-server sync) are not CSRF-prone — an attacker's site
		// can't set an Authorization header on a cross-origin request — so they
		// are exempt. Cookie-authenticated mutating requests must present a
		// double-submit token (header == cookie).
		if !usingToken && isStateChanging(r.Method) && !csrfValid(r) {
			logSecurityDenial(r, "csrf.rejected", u.ID, "missing or invalid double-submit CSRF token")
			writeJSONErr(w, http.StatusForbidden, "missing or invalid CSRF token")
			return
		}

		// Determine the effective role. For bearer tokens, clamp the stamped
		// token role to the live owner's role so a token can never out-rank its
		// owner, even if the owner was demoted after the token was minted.
		effective := *u
		if usingToken {
			effective.Role = clampRole(tokenRole, u.Role)
		}

		if level == accessAdmin && effective.Role != "admin" {
			logSecurityDenial(r, "authz.rbac_denied", effective.ID, "role="+effective.Role+" reached admin-only route")
			writeJSONErr(w, http.StatusForbidden, "admin access required")
			return
		}

		ctx := context.WithValue(r.Context(), currentUserKey, &effective)
		if usingToken && tokenName != "" {
			ctx = context.WithValue(ctx, currentTokenNameKey, tokenName)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// clampRole returns the lesser of the token role and the owner role. "admin"
// outranks "user"; anything unrecognized is treated as "user".
func clampRole(tokenRole, ownerRole string) string {
	if rank(tokenRole) < rank(ownerRole) {
		return norm(tokenRole)
	}
	return norm(ownerRole)
}

func rank(role string) int {
	if role == "admin" {
		return 1
	}
	return 0
}

func norm(role string) string {
	if role == "admin" {
		return "admin"
	}
	return "user"
}

// bypassAllowed reports whether the auth kill switch applies to this request.
// The switch must be (1) compiled in (dev build) AND enabled, AND (2) the
// request must originate from loopback. A non-loopback request is never
// bypassed even on a dev build, so a misconfigured dev binary exposed to a
// network still enforces auth. (SA-009)
func (s *Service) bypassAllowed(r *http.Request) bool {
	return s.Disabled && isLoopbackRequest(r)
}

// isLoopbackRequest reports whether the request's remote address is a loopback
// address. Proxy headers (X-Forwarded-For et al.) are deliberately ignored: a
// reverse proxy would make every request look loopback, defeating the gate.
func isLoopbackRequest(r *http.Request) bool {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}

func (s *Service) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.bypassAllowed(r) {
			next(w, r)
			return
		}
		u := CurrentUser(r)
		if u == nil || u.Role != "admin" {
			id := "anon"
			reason := "no authenticated user"
			if u != nil {
				id = u.ID
				reason = "role=" + u.Role + " reached admin-only route"
			}
			logSecurityDenial(r, "authz.rbac_denied", id, reason)
			writeJSONErr(w, http.StatusForbidden, "admin access required")
			return
		}
		next(w, r)
	}
}

// bearerToken extracts the token from an "Authorization: Bearer <token>" header.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return strings.TrimSpace(h[len(prefix):])
	}
	return ""
}

func CurrentUser(r *http.Request) *User {
	v := r.Context().Value(currentUserKey)
	if v == nil {
		return nil
	}
	u, ok := v.(*User)
	if !ok {
		return nil
	}
	return u
}

// WithUser returns a copy of r with the given user set in context.
// Intended for use in tests that need to simulate authenticated requests.
func WithUser(r *http.Request, u *User) *http.Request {
	ctx := context.WithValue(r.Context(), currentUserKey, u)
	return r.WithContext(ctx)
}

// CurrentTokenName returns the name of the API token that authenticated the
// request, or "" when the request used a browser session cookie or had no token
// name attached.
func CurrentTokenName(r *http.Request) string {
	v := r.Context().Value(currentTokenNameKey)
	if v == nil {
		return ""
	}
	name, ok := v.(string)
	if !ok {
		return ""
	}
	return name
}

// WithTokenName returns a copy of r with the given API token name set in
// context. Intended for use in tests.
func WithTokenName(r *http.Request, tokenName string) *http.Request {
	ctx := context.WithValue(r.Context(), currentTokenNameKey, tokenName)
	return r.WithContext(ctx)
}

func writeJSONErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   msg,
	})
}
