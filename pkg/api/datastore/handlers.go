package datastore

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

type Handler struct {
	mgr    *ds.Manager
	cfgMgr *cfg.Manager
}

func NewHandler(mgr *ds.Manager, cfgMgr *cfg.Manager) *Handler {
	return &Handler{mgr: mgr, cfgMgr: cfgMgr}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/datastores", h.handleList)
	mux.HandleFunc("/api/datastores/probe", h.handleProbe)
	mux.HandleFunc("/api/datastores/", h.handleRouter)
}

// handleProbe inspects a prospective datastore path and returns storage
// warnings (network share, HDD, low space) before the user commits.
func (h *Handler) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	path := r.URL.Query().Get("path")
	if path == "" {
		writeErr(w, http.StatusBadRequest, "path is required")
		return
	}
	writeOK(w, ds.Probe(path))
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeOK(w, h.mgr.List())
	case http.MethodPost:
		var req struct {
			Name    string `json:"name"`
			Path    string `json:"path"`
			Comment string `json:"comment"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		c, err := h.mgr.Create(req.Name, req.Path, req.Comment)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cs := bkp.NewChunkStore(c.Path)
		if err := cs.Init(); err != nil {
			log.Printf("[datastore] chunk store init failed for %s: %v", c.Name, err)
		}
		// Verify-on-by-default: provision a daily verify job so the scheduler
		// runs self-healing verify without the user having to configure one.
		if jm, jerr := ds.NewJobManager(c.Name); jerr == nil {
			if _, cerr := jm.VerifyJobs.Create(ds.VerifyJob{Name: "default", Schedule: "daily", Comment: "auto-created"}); cerr != nil {
				log.Printf("[datastore] default verify job for %s: %v", c.Name, cerr)
			}
		}
		writeOK(w, c)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// handleRouter parses /api/datastores/{name}[/{resource}[/{subname}]]
func (h *Handler) handleRouter(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/datastores/")
	parts := strings.SplitN(rest, "/", 3)
	name := parts[0]
	if name == "" {
		writeErr(w, http.StatusBadRequest, "datastore name required")
		return
	}

	resource := ""
	subName := ""
	if len(parts) >= 2 {
		resource = parts[1]
	}
	if len(parts) >= 3 {
		subName = parts[2]
	}

	if resource == "" {
		h.handleItem(w, r, name)
		return
	}

	switch resource {
	case "status":
		h.handleStatus(w, r, name)
	case "content":
		h.handleContent(w, r, name)
	case "gc":
		h.handleGC(w, r, name)
	case "verify":
		h.handleVerify(w, r, name)
	case "tasks":
		h.handleTasks(w, r, name)
	case "cloud-push":
		h.handleCloudPush(w, r, name)
	case "prune":
		h.handlePrune(w, r, name)
	case "prune-gc":
		h.handlePruneGC(w, r, name, subName)
	case "sync-jobs":
		h.handleSyncJobs(w, r, name, subName)
	case "verify-jobs":
		h.handleVerifyJobs(w, r, name, subName)
	case "options":
		h.handleOptions(w, r, name)
	case "permissions":
		h.handlePermissions(w, r, name)
	default:
		writeErr(w, http.StatusNotFound, "unknown resource: "+resource)
	}
}

func (h *Handler) handleItem(w http.ResponseWriter, r *http.Request, name string) {
	switch r.Method {
	case http.MethodGet:
		c := h.mgr.Get(name)
		if c == nil {
			writeErr(w, http.StatusNotFound, "datastore not found")
			return
		}
		writeOK(w, c)
	case http.MethodDelete:
		if err := h.mgr.Delete(name); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	status, err := ds.GetStatus(c.Path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, status)
}

func (h *Handler) handleContent(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	groups, err := ds.ListContent(c.Path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, groups)
}

func (h *Handler) handleOptions(w http.ResponseWriter, r *http.Request, name string) {
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeOK(w, optionsResponse(*c))
	case http.MethodPut:
		var req struct {
			Comment   string `json:"comment"`
			Removable *bool  `json:"removable"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		updated, err := h.mgr.UpdateComment(name, req.Comment)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Removable != nil {
			updated, err = h.mgr.SetRemovable(name, *req.Removable)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		writeOK(w, optionsResponse(*updated))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// optionsResponse augments the stored config with the live mount state, so the
// UI can show whether a removable disk is currently connected.
func optionsResponse(c ds.Config) map[string]interface{} {
	return map[string]interface{}{
		"name":       c.Name,
		"path":       c.Path,
		"comment":    c.Comment,
		"created_at": c.CreatedAt,
		"removable":  c.Removable,
		"last_seen":  c.LastSeen,
		"mounted":    ds.IsMountpoint(c.Path),
	}
}

func (h *Handler) handlePermissions(w http.ResponseWriter, r *http.Request, name string) {
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	aclPath := "/datastore/" + name

	switch r.Method {
	case http.MethodGet:
		all := h.cfgMgr.Permissions.List()
		var filtered []cfg.Permission
		for _, p := range all {
			if p.Path == aclPath {
				filtered = append(filtered, p)
			}
		}
		writeOK(w, filtered)
	case http.MethodPost:
		var perm cfg.Permission
		if err := json.NewDecoder(r.Body).Decode(&perm); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		perm.Path = aclPath
		perm.CreatedAt = time.Now().UTC()
		created, err := h.cfgMgr.Permissions.Create(perm)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, created)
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
