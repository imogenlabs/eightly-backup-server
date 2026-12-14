// Package agents handles agent enrollment: an admin mints a single-use,
// time-limited enrollment token; an agent exchanges it (unauthenticated) for
// its own scoped API token. Keeps long-lived credentials off new hosts.
package agents

import (
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/apierr"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

type Handler struct {
	mgr     *cfg.Manager
	limiter *enrollLimiter
}

func NewHandler(mgr *cfg.Manager) *Handler {
	return &Handler{mgr: mgr, limiter: newEnrollLimiter()}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/agents/enroll-tokens", h.handleEnrollTokens)
	mux.HandleFunc("/api/agents/enroll-tokens/", h.handleEnrollTokenItem)
	mux.HandleFunc("/api/agents/enroll", h.handleEnroll)
}

// handleEnrollTokens: admin lists (masked) or mints enrollment tokens.
func (h *Handler) handleEnrollTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		out := []map[string]interface{}{}
		for _, t := range h.mgr.EnrollTokens.List() {
			out = append(out, map[string]interface{}{
				"name": t.Name, "expire": t.Expire, "used": t.Used,
				"used_by": t.UsedBy, "comment": t.Comment, "created_at": t.CreatedAt,
			})
		}
		writeOK(w, out)
	case http.MethodPost:
		var req struct {
			Name       string `json:"name"`
			Comment    string `json:"comment"`
			TTLMinutes int    `json:"ttl_minutes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.Name) == "" {
			writeErr(w, http.StatusBadRequest, "name required")
			return
		}
		ttl := req.TTLMinutes
		if ttl <= 0 {
			ttl = 60
		}
		plaintext, hash, err := cfg.GenerateEnrollToken()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to generate token")
			return
		}
		et := cfg.EnrollToken{
			Name: req.Name, SecretHash: hash, Comment: req.Comment,
			Expire:    time.Now().Add(time.Duration(ttl) * time.Minute).UTC().Format(time.RFC3339),
			CreatedAt: time.Now().UTC(),
		}
		if u := auth.CurrentUser(r); u != nil {
			et.UserID = u.ID
		}
		item, err := h.mgr.EnrollTokens.Create(et)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create enrollment token", err)
			return
		}
		// Plaintext returned exactly once; only the hash is stored.
		writeOK(w, map[string]interface{}{"token": plaintext, "name": item.Name, "expire": item.Expire})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleEnrollTokenItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/agents/enroll-tokens/")
	if err := h.mgr.EnrollTokens.Delete(name); err != nil {
		apierr.WriteError(w, r, http.StatusNotFound, "could not delete enrollment token", err)
		return
	}
	writeOK(w, map[string]string{"deleted": name})
}

// handleEnroll (public, token-gated): exchange a valid enrollment token for a
// per-agent API token. Single-use — the enrollment token is consumed.
func (h *Handler) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// Per-IP rate limit (SA-028 / EBS-99): this endpoint is unauthenticated, so
	// throttle before doing any token work to blunt enrollment-token spraying.
	if retry, ok := h.limiter.allow(clientIP(r)); !ok {
		w.Header().Set("Retry-After", retry)
		writeErr(w, http.StatusTooManyRequests, "too many enrollment attempts; try again later")
		return
	}
	var req struct {
		Token string `json:"token"`
		Agent string `json:"agent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" || req.Agent == "" {
		writeErr(w, http.StatusBadRequest, "token and agent required")
		return
	}
	uid, ok := h.mgr.ConsumeEnrollToken(req.Token, req.Agent, time.Now())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "invalid, expired, or already-used enrollment token")
		return
	}
	plaintext, hash, err := cfg.GenerateAPIToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to issue token")
		return
	}
	// The agent sends its hostname, and hostnames carry dots ("Mac.local",
	// "db1.example.com") that token names do not allow. The enrollment token
	// is already spent, so the name must not be a reason to fail.
	agentName := SanitizeAgentName(req.Agent)
	at := cfg.APIToken{
		Name: "agent-" + agentName, UserID: uid, Role: "user", Enabled: true, SecretHash: hash,
		Comment: "enrolled agent " + req.Agent, CreatedAt: time.Now().UTC(),
	}
	if _, err := h.mgr.APITokens.Create(at); err != nil {
		at.Name = "agent-" + agentName + "-" + time.Now().UTC().Format("20060102150405")
		if _, err2 := h.mgr.APITokens.Create(at); err2 != nil {
			// Log internals; return a generic message (SA-027 / EBS-98).
			log.Printf("[agents] issue API token for %q failed: %v", req.Agent, err2)
			writeErr(w, http.StatusInternalServerError, "failed to issue token")
			return
		}
	}
	writeOK(w, map[string]string{"token": plaintext, "name": at.Name})
}

var tokenNameUnsafe = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

// SanitizeAgentName converts an agent name or backup ID into the token-safe
// form used in enrolled agent API token names ("agent-<sanitized>").
func SanitizeAgentName(name string) string {
	return tokenNameUnsafe.ReplaceAllString(name, "-")
}

func writeOK(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "data": data})
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": msg})
}
