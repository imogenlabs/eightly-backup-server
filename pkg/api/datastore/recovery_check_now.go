package datastore

import (
	"net/http"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// SetRecoveryCheckRunner gives the handler the scheduler's way to start a
// recovery check at once. It reports false when one is already running.
func (h *Handler) SetRecoveryCheckRunner(fn func(ds.Config) bool) { h.runRecoveryCheck = fn }

// handleRecoveryCheckNow is "Test restore now": it starts the datastore's
// recovery check in the background and answers at once. The result appears on
// the Readiness tab and as a task. POST under /api/datastores/ is admin only.
func (h *Handler) handleRecoveryCheckNow(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	if h.runRecoveryCheck == nil {
		writeErr(w, http.StatusServiceUnavailable, "test restores are not available on this server yet")
		return
	}
	if !h.runRecoveryCheck(*c) {
		writeErr(w, http.StatusConflict, "a test restore of this datastore is already running")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"success":true,"data":{"started":true}}`))
}
