package acl

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
)

type Handler struct {
	mgr *cfg.Manager
}

func NewHandler(mgr *cfg.Manager) *Handler {
	return &Handler{mgr: mgr}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/config/acl/tokens", h.handleTokensList)
	mux.HandleFunc("/api/config/acl/tokens/", h.handleTokensItem)
	mux.HandleFunc("/api/config/acl/permissions", h.handlePermissionsList)
	mux.HandleFunc("/api/config/acl/permissions/", h.handlePermissionsItem)
}

// --- API Tokens ---

func (h *Handler) handleTokensList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeOK(w, h.mgr.APITokens.List())
	case http.MethodPost:
		var req cfg.APIToken
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.CreatedAt = time.Now().UTC()
		if req.TokenID == "" {
			req.TokenID = req.Name
		}
		item, err := h.mgr.APITokens.Create(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, item)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleTokensItem(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/config/acl/tokens/")
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}

	switch r.Method {
	case http.MethodDelete:
		if err := h.mgr.APITokens.Delete(name); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// --- Permissions (ACLs) ---

func (h *Handler) handlePermissionsList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeOK(w, h.mgr.Permissions.List())
	case http.MethodPost:
		var req cfg.Permission
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.CreatedAt = time.Now().UTC()
		item, err := h.mgr.Permissions.Create(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, item)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handlePermissionsItem(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/config/acl/permissions/")
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}

	switch r.Method {
	case http.MethodDelete:
		if err := h.mgr.Permissions.Delete(name); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func writeOK(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    data,
	})
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   msg,
	})
}
