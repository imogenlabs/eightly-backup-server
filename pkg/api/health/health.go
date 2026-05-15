package health

import (
	"encoding/json"
	"net/http"
	"time"
)

type Handler struct {
	startTime time.Time
}

func NewHandler() *Handler {
	return &Handler{startTime: time.Now()}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/health", h.handleHealth)
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data": map[string]interface{}{
			"status":    "healthy",
			"server":    "eightly-backup-server",
			"timestamp": time.Now(),
			"uptime":    time.Since(h.startTime).String(),
		},
	})
}
