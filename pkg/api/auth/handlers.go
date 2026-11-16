package auth

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/pkg/api/apierr"
)

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/auth/status", s.handleStatus)
	mux.HandleFunc("/api/auth/setup", s.handleSetup)
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/auth/me", s.handleMe)
	mux.HandleFunc("/api/auth/change-password", s.handleChangePassword)
	mux.HandleFunc("/api/users", s.RequireAdmin(s.handleUsersCollection))
	mux.HandleFunc("/api/users/", s.RequireAdmin(s.handleUsersItem))
}

func writeJSON(w http.ResponseWriter, code int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func readJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	// This endpoint is unauthenticated, so it discloses only the single bit the
	// first-run setup flow needs: whether an admin account already exists. The
	// auth kill-switch state ("disabled") is a security-relevant config detail and
	// is NOT leaked to anonymous callers (SA-022 / EBS-93); authenticated state is
	// reported by /api/auth/me instead.
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":    true,
		"configured": s.Store.Count() > 0,
	})
}

func (s *Service) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Email    string `json:"email"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	// Decode before locking so a slow request cannot hold up another owner.
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.Store.Count() > 0 {
		writeJSONErr(w, http.StatusConflict, "setup already complete; use /api/auth/login")
		return
	}
	u, err := s.Store.Create(req.Username, req.Email, "admin", req.Password, false)
	if err != nil {
		apierr.WriteError(w, r, http.StatusBadRequest, "could not create admin account", err)
		return
	}
	if err := s.Session.Issue(w, r, u.ID, u.TokenVersion); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "failed to issue session")
		return
	}
	IssueCSRFCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"data":    u.Public(),
	})
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	// Throttle/lockout before touching the credential store, so a locked client
	// or account can't keep spending bcrypt cycles (SA-017). The check is by
	// client IP AND by target username; either being locked blocks the attempt.
	if retry, ok := s.loginLimiter.allow(clientIP(r), req.Username); !ok {
		w.Header().Set("Retry-After", retry)
		writeJSONErr(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	u, err := s.Store.Authenticate(req.Username, req.Password)
	if err != nil {
		s.loginLimiter.recordFailure(clientIP(r), req.Username)
		writeJSONErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.loginLimiter.recordSuccess(clientIP(r), req.Username)
	if err := s.Session.Issue(w, r, u.ID, u.TokenVersion); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "failed to issue session")
		return
	}
	IssueCSRFCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"data":    u.Public(),
	})
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	// Revoke every session for this user, not just clear the current cookie, so
	// a copy of the cookie taken before logout also stops working (SA-018).
	if uid, _ := s.Session.UserIDFromRequest(r); uid != "" {
		_, _ = s.Store.BumpTokenVersion(uid)
	}
	s.Session.Clear(w, r)
	writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
}

func (s *Service) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	// Note: /api/auth/me never forges an admin identity, even when the dev-only
	// auth kill switch is active. It reports the real authenticated user (set in
	// context by the middleware) or "not logged in". Forging an admin here would
	// let a kill-switched build report admin to the UI and leak that bypass into
	// any code that trusts the response (SA-009).
	u := CurrentUser(r)
	if u == nil {
		if s.Store.Count() == 0 {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":    true,
				"configured": false,
			})
			return
		}
		writeJSONErr(w, http.StatusUnauthorized, "not logged in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"data":    u.Public(),
	})
}

func (s *Service) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	u := CurrentUser(r)
	if u == nil {
		writeJSONErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !s.Store.VerifyPassword(u.ID, req.CurrentPassword) {
		writeJSONErr(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	must := false
	updated, err := s.Store.Update(u.ID, "", "", req.NewPassword, &must)
	if err != nil {
		apierr.WriteError(w, r, http.StatusBadRequest, "could not change password", err)
		return
	}
	// Update bumped the token version, invalidating every existing cookie
	// (including this request's). Re-issue a fresh cookie at the new version so
	// the caller stays signed in on this device while other sessions are
	// revoked (SA-018).
	if err := s.Session.Issue(w, r, updated.ID, updated.TokenVersion); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "failed to refresh session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
}

func (s *Service) handleUsersCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		users := s.Store.List()
		out := make([]PublicUser, 0, len(users))
		for i := range users {
			out = append(out, users[i].Public())
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"data":    out,
		})
	case http.MethodPost:
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Role     string `json:"role"`
			Password string `json:"password"`
		}
		if err := readJSON(r, &req); err != nil {
			writeJSONErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if req.Role == "" {
			req.Role = "user"
		}
		u, err := s.Store.Create(req.Username, req.Email, req.Role, req.Password, true)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create user", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"data":    u.Public(),
		})
	default:
		writeJSONErr(w, http.StatusMethodNotAllowed, "GET or POST only")
	}
}

func (s *Service) handleUsersItem(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/users/")
	parts := strings.SplitN(path, "/", 2)
	id := parts[0]
	if id == "" {
		writeJSONErr(w, http.StatusBadRequest, "user id required")
		return
	}

	if len(parts) == 2 && parts[1] == "reset-password" {
		if r.Method != http.MethodPost {
			writeJSONErr(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		var req struct {
			NewPassword string `json:"new_password"`
		}
		if err := readJSON(r, &req); err != nil {
			writeJSONErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		must := true
		if _, err := s.Store.Update(id, "", "", req.NewPassword, &must); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not reset password", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
		return
	}

	switch r.Method {
	case http.MethodGet:
		u := s.Store.ByID(id)
		if u == nil {
			writeJSONErr(w, http.StatusNotFound, "user not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"data":    u.Public(),
		})
	case http.MethodPut:
		var req struct {
			Email string `json:"email"`
			Role  string `json:"role"`
		}
		if err := readJSON(r, &req); err != nil {
			writeJSONErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		u, err := s.Store.Update(id, req.Email, req.Role, "", nil)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not update user", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"data":    u.Public(),
		})
	case http.MethodDelete:
		caller := CurrentUser(r)
		if caller != nil && caller.ID == id {
			writeJSONErr(w, http.StatusBadRequest, "cannot delete your own account")
			return
		}
		if err := s.Store.Delete(id); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete user", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
	default:
		writeJSONErr(w, http.StatusMethodNotAllowed, "GET, PUT, or DELETE")
	}
}
