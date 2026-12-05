package node

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	nodeinfo "github.com/imogenlabs/eightly-backup-server/internal/node"
)

type Handler struct {
	dsMgr *ds.Manager
}

func NewHandler(dsMgr *ds.Manager) *Handler {
	return &Handler{dsMgr: dsMgr}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/node/status", h.handleStatus)
	mux.HandleFunc("/api/node/notes", h.handleNotes)
	mux.HandleFunc("/api/node/disks", h.handleDisks)
	mux.HandleFunc("/api/node/directories", h.handleDirectories)
	mux.HandleFunc("/api/node/zfs/pools", h.handleZFSPools)
	mux.HandleFunc("/api/node/zfs/datasets", h.handleZFSDatasets)
	mux.HandleFunc("/api/node/chunk-stats", h.handleChunkStats)
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	status, err := nodeinfo.GetStatus()
	if err != nil {
		serverErr(w, "GetStatus", err)
		return
	}
	writeOK(w, status)
}

func (h *Handler) handleNotes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		notes, err := nodeinfo.GetNotes()
		if err != nil {
			serverErr(w, "GetNotes", err)
			return
		}
		writeOK(w, notes)
	case http.MethodPut:
		var req struct {
			Notes string `json:"notes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if err := nodeinfo.SaveNotes(req.Notes); err != nil {
			serverErr(w, "SaveNotes", err)
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleDisks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	disks, err := nodeinfo.ListDisks()
	if err != nil {
		serverErr(w, "ListDisks", err)
		return
	}
	writeOK(w, disks)
}

func (h *Handler) handleDirectories(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	dirs, err := nodeinfo.ListDirectories()
	if err != nil {
		serverErr(w, "ListDirectories", err)
		return
	}
	writeOK(w, dirs)
}

func (h *Handler) handleZFSPools(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	pools, err := nodeinfo.ListZFSPools()
	if err != nil {
		serverErr(w, "ListZFSPools", err)
		return
	}
	writeOK(w, pools)
}

func (h *Handler) handleZFSDatasets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	datasets, err := nodeinfo.ListZFSDatasets()
	if err != nil {
		serverErr(w, "ListZFSDatasets", err)
		return
	}
	writeOK(w, datasets)
}

func (h *Handler) handleChunkStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var totalChunks, totalChunkBytes, totalManifestBytes int64
	// The oldest contributing measurement dates the total: a figure is only as
	// current as its stalest part (EBS-178). Stores still waiting on their first
	// scan leave measuredAt nil, which the client reads as "counting".
	var measuredAt *time.Time
	counted := 0
	for _, store := range h.dsMgr.List() {
		st, err := ds.GetStatus(store.Path)
		if err != nil {
			continue
		}
		if st.ChunkStatsAt == nil {
			continue
		}
		counted++
		if measuredAt == nil || st.ChunkStatsAt.Before(*measuredAt) {
			measuredAt = st.ChunkStatsAt
		}
		totalChunks += st.ChunkCount
		totalChunkBytes += st.ChunkBytes
		if st.DedupRatio > 0 && st.ChunkBytes > 0 {
			logical := st.DedupRatio * float64(st.ChunkBytes)
			if logical > float64(1<<62) {
				logical = float64(1 << 62)
			}
			totalManifestBytes = bkp.AddSizes(totalManifestBytes, int64(logical))
		}
	}

	dedupRatio := 1.0
	if totalChunkBytes > 0 && totalManifestBytes > 0 {
		dedupRatio = float64(totalManifestBytes) / float64(totalChunkBytes)
	}

	writeOK(w, map[string]interface{}{
		"total_chunks": totalChunks,
		"total_bytes":  totalChunkBytes,
		"total_human":  formatHumanBytes(uint64(totalChunkBytes)),
		"dedup_ratio":  dedupRatio,
		"measured_at":  measuredAt,
		"measured":     counted > 0,
	})
}

func formatHumanBytes(b uint64) string {
	if b == 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	size := float64(b)
	for size >= 1024 && i < len(units)-1 {
		size /= 1024
		i++
	}
	return fmt.Sprintf("%.2f %s", size, units[i])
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

// serverErr logs the real error server-side and returns a generic 500 to the
// client, so internal details (paths, command output) never leak (SA-027 / EBS-98).
func serverErr(w http.ResponseWriter, where string, err error) {
	log.Printf("[node] %s: %v", where, err)
	writeErr(w, http.StatusInternalServerError, "internal server error")
}
