package acl

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/apierr"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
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
		// Never expose stored hashes over the API.
		tokens := h.mgr.APITokens.List()
		for i := range tokens {
			tokens[i].SecretHash = ""
		}
		writeOK(w, tokens)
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
		// Scope the token to the authenticated user so it inherits their role.
		// Stamp the creator's role onto the token and never let a caller mint a
		// token that out-ranks themselves (SA-001).
		if u := auth.CurrentUser(r); u != nil {
			req.UserID = u.ID
			req.Role = clampRole(req.Role, u.Role)
		} else {
			req.Role = "user"
		}
		req.Enabled = true

		plaintext, hash, err := cfg.GenerateAPIToken()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to generate token")
			return
		}
		req.SecretHash = hash

		item, err := h.mgr.APITokens.Create(req)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create API token", err)
			return
		}
		// Return the plaintext token exactly once; it is never persisted or
		// retrievable again. The stored item carries only the hash.
		writeOK(w, map[string]interface{}{
			"token":    plaintext,
			"name":     item.Name,
			"token_id": item.TokenID,
			"userid":   item.UserID,
		})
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
			apierr.WriteError(w, r, http.StatusNotFound, "could not delete API token", err)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create permission", err)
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
			apierr.WriteError(w, r, http.StatusNotFound, "could not delete permission", err)
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// clampRole returns the lesser of the requested token role and the minter's
// role, so a token can never be created with more privilege than its creator.
func clampRole(requested, minter string) string {
	norm := func(r string) string {
		if r == "admin" {
			return "admin"
		}
		return "user"
	}
	if minter != "admin" {
		return "user"
	}
	return norm(requested)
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
