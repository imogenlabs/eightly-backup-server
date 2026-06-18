package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
)

type ctxKey string

const currentUserKey ctxKey = "ebs.currentUser"

type Service struct {
	Store    *Store
	Session  *SessionManager
	Disabled bool

	// TokenVerifier, if set, resolves an "Authorization: Bearer <token>"
	// credential to a user ID and the role the token grants. Used for
	// programmatic/inter-server access (e.g. sync pulls, agents) alongside the
	// cookie session. The role is clamped to the live owner's role in the
	// middleware so a token can never out-rank its owner (SA-001). Optional.
	TokenVerifier func(bearer string) (userID, role string, ok bool)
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
		Store:    store,
		Session:  sess,
		Disabled: os.Getenv("EBS_AUTH_DISABLED") == "1",
	}, nil
}

// isPublic reports whether a path requires no authentication. It defers to the
// central authorization policy so the public list has a single source of truth.
func isPublic(path string) bool {
	level, ok := requiredAccess("", path)
	return ok && level == accessPublic
}

func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Disabled {
			next.ServeHTTP(w, r)
			return
		}

		level, matched := requiredAccess(r.Method, r.URL.Path)

		// Default-DENY: any /api/ route with no policy entry fails closed so
		// new endpoints can never ship role-blind (SA-001).
		if !matched {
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
			writeJSONErr(w, http.StatusServiceUnavailable, "server not initialized: complete first-boot setup")
			return
		}

		userID := s.Session.UserIDFromRequest(r)
		tokenRole := ""
		usingToken := false
		if userID == "" && s.TokenVerifier != nil {
			if bearer := bearerToken(r); bearer != "" {
				if uid, role, ok := s.TokenVerifier(bearer); ok {
					userID = uid
					tokenRole = role
					usingToken = true
				}
			}
		}
		if userID == "" {
			writeJSONErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		u := s.Store.ByID(userID)
		if u == nil {
			writeJSONErr(w, http.StatusUnauthorized, "session refers to unknown user")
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
			writeJSONErr(w, http.StatusForbidden, "admin access required")
			return
		}

		ctx := context.WithValue(r.Context(), currentUserKey, &effective)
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

func (s *Service) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Disabled {
			next(w, r)
			return
		}
		u := CurrentUser(r)
		if u == nil || u.Role != "admin" {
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

func writeJSONErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   msg,
	})
}
