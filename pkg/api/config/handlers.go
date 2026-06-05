package config

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	"github.com/imogenlabs/eightly-backup-server/internal/notify"
)

type Handler struct {
	mgr *cfg.Manager
}

func NewHandler(mgr *cfg.Manager) *Handler {
	return &Handler{mgr: mgr}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/config/remotes", h.handleRemotesList)
	mux.HandleFunc("/api/config/remotes/", h.handleRemotesItem)
	mux.HandleFunc("/api/config/traffic-control", h.handleTrafficList)
	mux.HandleFunc("/api/config/traffic-control/", h.handleTrafficItem)
	mux.HandleFunc("/api/config/notifications", h.handleNotificationsList)
	mux.HandleFunc("/api/config/notifications/", h.handleNotificationsItem)
}

// --- Remotes ---

func (h *Handler) handleRemotesList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeOK(w, maskRemotes(h.mgr.Remotes.List()))
	case http.MethodPost:
		var req cfg.Remote
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if req.Port == 0 {
			req.Port = 8007
		}
		req.CreatedAt = time.Now().UTC()
		item, err := h.mgr.Remotes.Create(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, maskRemote(*item))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// maskRemote replaces the stored token with a boolean presence flag so secrets
// never leave the server, while the UI can still show "token set".
func maskRemote(r cfg.Remote) map[string]interface{} {
	return map[string]interface{}{
		"name":        r.Name,
		"host":        r.Host,
		"port":        r.Port,
		"auth_id":     r.AuthID,
		"fingerprint": r.Fingerprint,
		"comment":     r.Comment,
		"created_at":  r.CreatedAt,
		"has_token":   r.HasToken(),
	}
}

func maskRemotes(rs []cfg.Remote) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(rs))
	for _, r := range rs {
		out = append(out, maskRemote(r))
	}
	return out
}

func (h *Handler) handleRemotesItem(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/config/remotes/")
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		item := h.mgr.Remotes.Get(name)
		if item == nil {
			writeErr(w, http.StatusNotFound, "remote not found")
			return
		}
		writeOK(w, maskRemote(*item))
	case http.MethodPut:
		var req cfg.Remote
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.Name = name
		if req.Port == 0 {
			req.Port = 8007
		}
		// Preserve server-managed/secret fields the edit form can't safely
		// re-send: the token (masked on read), the TOFU fingerprint (if the
		// edit left it blank), and the original creation time.
		if existing := h.mgr.Remotes.Get(name); existing != nil {
			if req.Token == "" {
				req.Token = existing.Token
			}
			if req.Fingerprint == "" {
				req.Fingerprint = existing.Fingerprint
			}
			req.CreatedAt = existing.CreatedAt
		}
		item, err := h.mgr.Remotes.Update(name, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, maskRemote(*item))
	case http.MethodDelete:
		if err := h.mgr.Remotes.Delete(name); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// --- Traffic Control ---

func (h *Handler) handleTrafficList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeOK(w, h.mgr.TrafficControl.List())
	case http.MethodPost:
		var req cfg.TrafficRule
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.CreatedAt = time.Now().UTC()
		item, err := h.mgr.TrafficControl.Create(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, item)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleTrafficItem(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/config/traffic-control/")
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		item := h.mgr.TrafficControl.Get(name)
		if item == nil {
			writeErr(w, http.StatusNotFound, "traffic rule not found")
			return
		}
		writeOK(w, item)
	case http.MethodPut:
		var req cfg.TrafficRule
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.Name = name
		item, err := h.mgr.TrafficControl.Update(name, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, item)
	case http.MethodDelete:
		if err := h.mgr.TrafficControl.Delete(name); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// --- Notifications ---

func (h *Handler) handleNotificationsList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeOK(w, h.mgr.Notifications.List())
	case http.MethodPost:
		var req cfg.Notification
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.CreatedAt = time.Now().UTC()
		item, err := h.mgr.Notifications.Create(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, item)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleNotificationsItem(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/config/notifications/")
	name = strings.TrimSuffix(name, "/test")
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}

	if strings.HasSuffix(r.URL.Path, "/test") {
		h.handleNotificationTest(w, r, name)
		return
	}

	switch r.Method {
	case http.MethodGet:
		item := h.mgr.Notifications.Get(name)
		if item == nil {
			writeErr(w, http.StatusNotFound, "notification target not found")
			return
		}
		writeOK(w, item)
	case http.MethodPut:
		var req cfg.Notification
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.Name = name
		item, err := h.mgr.Notifications.Update(name, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, item)
	case http.MethodDelete:
		if err := h.mgr.Notifications.Delete(name); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleNotificationTest(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	item := h.mgr.Notifications.Get(name)
	if item == nil {
		writeErr(w, http.StatusNotFound, "notification target not found")
		return
	}
	if err := notify.Send(item.Type, item.Endpoint, "Eight.ly Backup Server — test notification",
		"This is a test notification from Eight.ly Backup Server. If you received it, alerts are working."); err != nil {
		writeErr(w, http.StatusBadGateway, "delivery failed: "+err.Error())
		return
	}
	writeOK(w, map[string]string{"status": "ok", "message": "test notification sent"})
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
