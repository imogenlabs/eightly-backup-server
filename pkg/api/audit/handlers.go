// Package audit exposes the durable security audit store (EBS-125) over an
// admin-only HTTP API. The store itself lives in internal/audit; this package is
// the thin read/verify surface.
//
// Authorization is enforced centrally by the auth middleware's policy: the
// "/api/audit/" prefix is mapped to accessAdmin (see pkg/api/auth/policy.go), so
// a non-admin never reaches these handlers. They therefore don't re-check the
// role — matching how the node and config handlers rely on the central policy.
package audit

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/imogenlabs/eightly-backup-server/internal/audit"
)

type Handler struct {
	store *audit.Store
}

// NewHandler builds the audit API handler over the given store. A nil store is
// tolerated (the endpoints return 503) so the server can boot even if the audit
// DB failed to open.
func NewHandler(store *audit.Store) *Handler {
	return &Handler{store: store}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/audit/log", h.handleLog)
	mux.HandleFunc("/api/audit/verify", h.handleVerify)
}

// handleLog returns the most recent audit entries, newest first. Accepts an
// optional ?limit=N (default 100, capped at 1000 by the store).
func (h *Handler) handleLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "audit store unavailable")
		return
	}
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			limit = n
		}
	}
	entries, err := h.store.Query(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to read audit log")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"entries": entries})
}

// handleVerify runs VerifyAuditChain and returns the result. An intact chain is
// 200 with ok=true; a broken chain is still 200 (the verification ran fine) with
// ok=false plus the offending row id and reason, so an operator/monitor can
// alert on tampering.
func (h *Handler) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "audit store unavailable")
		return
	}
	res, err := h.store.VerifyAuditChain()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to verify audit chain")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, code int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
