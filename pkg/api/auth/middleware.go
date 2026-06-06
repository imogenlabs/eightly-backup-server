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
	// credential to a user ID. Used for programmatic/inter-server access
	// (e.g. sync pulls) alongside the cookie session. Optional.
	TokenVerifier func(bearer string) (userID string, ok bool)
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

var publicPrefixes = []string{
	"/health",
	"/api/auth/login",
	"/api/auth/setup",
	"/api/auth/status",
	"/api/auth/logout",
}

var publicExact = []string{
	"/api/health",
	"/api/agents/enroll", // token-gated: agent exchanges an enroll token for an API token
}

func isPublic(path string) bool {
	if !strings.HasPrefix(path, "/api/") && path != "/metrics" {
		return true
	}
	for _, p := range publicPrefixes {
		if path == p || strings.HasPrefix(path, p+"/") || strings.HasPrefix(path, p+"?") {
			return true
		}
	}
	for _, p := range publicExact {
		if path == p {
			return true
		}
	}
	return false
}

func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Disabled {
			next.ServeHTTP(w, r)
			return
		}
		if isPublic(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if s.Store.Count() == 0 {
			next.ServeHTTP(w, r)
			return
		}
		userID := s.Session.UserIDFromRequest(r)
		if userID == "" && s.TokenVerifier != nil {
			if bearer := bearerToken(r); bearer != "" {
				if uid, ok := s.TokenVerifier(bearer); ok {
					userID = uid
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
		ctx := context.WithValue(r.Context(), currentUserKey, u)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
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
