package auth

import (
	"encoding/json"
	"net/http"
	"strings"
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
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":    true,
		"configured": s.Store.Count() > 0,
		"disabled":   s.Disabled,
	})
}

func (s *Service) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if s.Store.Count() > 0 {
		writeJSONErr(w, http.StatusConflict, "setup already complete; use /api/auth/login")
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
	u, err := s.Store.Create(req.Username, req.Email, "admin", req.Password, false)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Session.Issue(w, r, u.ID); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "failed to issue session")
		return
	}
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
	u, err := s.Store.Authenticate(req.Username, req.Password)
	if err != nil {
		writeJSONErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if err := s.Session.Issue(w, r, u.ID); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "failed to issue session")
		return
	}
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
	s.Session.Clear(w, r)
	writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
}

func (s *Service) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.Disabled {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"data": PublicUser{
				ID: "bypass", Username: "admin", Role: "admin",
				Status: "active",
			},
		})
		return
	}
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
	if _, err := s.Store.Update(u.ID, "", "", req.NewPassword, &must); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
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
			writeJSONErr(w, http.StatusBadRequest, err.Error())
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
			writeJSONErr(w, http.StatusBadRequest, err.Error())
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
			writeJSONErr(w, http.StatusBadRequest, err.Error())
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
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"success": true})
	default:
		writeJSONErr(w, http.StatusMethodNotAllowed, "GET, PUT, or DELETE")
	}
}
