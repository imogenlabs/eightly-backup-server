package config

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	"github.com/imogenlabs/eightly-backup-server/internal/notify"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/apierr"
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
	mux.HandleFunc("/api/config/s3-targets", h.handleS3List)
	mux.HandleFunc("/api/config/s3-targets/", h.handleS3Item)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create remote", err)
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

// --- S3 cloud targets ---

func maskS3(t cfg.S3Target) map[string]interface{} {
	return map[string]interface{}{
		"name":             t.Name,
		"endpoint":         t.Endpoint,
		"bucket":           t.Bucket,
		"region":           t.Region,
		"access_key_id":    t.AccessKeyID,
		"prefix":           t.Prefix,
		"use_ssl":          t.UseSSL,
		"object_lock_days": t.ObjectLockDays,
		"comment":          t.Comment,
		"created_at":       t.CreatedAt,
		"has_secret":       t.HasSecret(),
	}
}

func (h *Handler) handleS3List(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items := h.mgr.S3Targets.List()
		out := make([]map[string]interface{}, 0, len(items))
		for _, t := range items {
			out = append(out, maskS3(t))
		}
		writeOK(w, out)
	case http.MethodPost:
		var req cfg.S3Target
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.CreatedAt = time.Now().UTC()
		item, err := h.mgr.S3Targets.Create(req)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create S3 target", err)
			return
		}
		writeOK(w, maskS3(*item))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleS3Item(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/config/s3-targets/")
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		item := h.mgr.S3Targets.Get(name)
		if item == nil {
			writeErr(w, http.StatusNotFound, "s3 target not found")
			return
		}
		writeOK(w, maskS3(*item))
	case http.MethodPut:
		var req cfg.S3Target
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		req.Name = name
		// Preserve the secret + created_at if the edit didn't supply a new secret.
		if existing := h.mgr.S3Targets.Get(name); existing != nil {
			if req.SecretKey == "" {
				req.SecretKey = existing.SecretKey
			}
			req.CreatedAt = existing.CreatedAt
		}
		item, err := h.mgr.S3Targets.Update(name, req)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not update S3 target", err)
			return
		}
		writeOK(w, maskS3(*item))
	case http.MethodDelete:
		if err := h.mgr.S3Targets.Delete(name); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete S3 target", err)
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not update remote", err)
			return
		}
		writeOK(w, maskRemote(*item))
	case http.MethodDelete:
		if err := h.mgr.Remotes.Delete(name); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete remote", err)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create traffic rule", err)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not update traffic rule", err)
			return
		}
		writeOK(w, item)
	case http.MethodDelete:
		if err := h.mgr.TrafficControl.Delete(name); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete traffic rule", err)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create notification target", err)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not update notification target", err)
			return
		}
		writeOK(w, item)
	case http.MethodDelete:
		if err := h.mgr.Notifications.Delete(name); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete notification target", err)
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
	if err := notify.Send(item.Type, item.Endpoint, item.AllowPrivate, "Eight.ly Backup Server — test notification",
		"This is a test notification from Eight.ly Backup Server. If you received it, alerts are working."); err != nil {
		// Log the underlying delivery error server-side; the client gets a generic
		// message so endpoint/transport internals aren't disclosed (SA-027 / EBS-98).
		log.Printf("[config] test notification to %q (%s) failed: %v", item.Name, item.Type, err)
		writeErr(w, http.StatusBadGateway, "delivery failed")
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
