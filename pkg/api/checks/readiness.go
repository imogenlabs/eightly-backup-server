package checks

import (
	"log"
	"net/http"
	"strings"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

func (h *Handler) handleReadinessRouter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/readiness/")
	if rest == "" || strings.Contains(rest, "/") {
		writeErr(w, http.StatusBadRequest, "path must be /api/readiness/{datastore}")
		return
	}

	cfg := h.authorizedStore(w, r, rest)
	if cfg == nil {
		return
	}

	nowFn := h.now
	if nowFn == nil {
		nowFn = time.Now
	}
	report, err := bkp.ReadinessWithin(cfg.Path, nowFn().UTC(), cfg.ReadinessWindow())
	if err != nil {
		log.Printf("[readiness] compute readiness for %s failed: %v", cfg.Name, err)
		writeErr(w, http.StatusInternalServerError, "could not compute readiness")
		return
	}
	report.Datastore = cfg.Name
	writeOK(w, report)
}
