package reader

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

type Handler struct {
	stores *ds.Manager
}

func NewHandler(stores *ds.Manager) *Handler {
	return &Handler{stores: stores}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/reader/", h.handleRouter)
}

func (h *Handler) handleRouter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/api/reader/")
	parts := strings.SplitN(rest, "/", 5)
	if len(parts) < 2 {
		writeErr(w, http.StatusBadRequest, "invalid reader path")
		return
	}

	storeName := parts[0]
	cfg := h.stores.Get(storeName)
	if cfg == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	// Multi-tenant isolation: non-admins may only read datastores they own.
	// Return 404 (not 403) so the existence of other tenants' stores is not
	// disclosed (SA-002).
	uid, isAdmin := callerIdentity(r)
	if !cfg.AccessibleBy(uid, isAdmin) {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	if parts[1] == "chunk" {
		if len(parts) < 3 || parts[2] == "" {
			writeErr(w, http.StatusBadRequest, "chunk digest required")
			return
		}
		h.handleDownloadChunk(w, r, cfg.Path, bkp.NormalizeDigest(parts[2]))
		return
	}

	if len(parts) == 3 {
		h.handleListSnapshots(w, cfg.Path, parts[1], parts[2])
		return
	}

	if len(parts) < 4 {
		writeErr(w, http.StatusBadRequest, "path must be /{store}/{type}/{id}/{timestamp}[/{filename}]")
		return
	}

	backupType := parts[1]
	backupID := parts[2]
	timestamp := parts[3]
	filename := ""
	if len(parts) == 5 {
		filename = parts[4]
	}

	snapDir := filepath.Join(cfg.Path, backupType, backupID, timestamp)

	if filename == "" {
		h.handleListSnapshot(w, cfg.Path, snapDir)
	} else {
		h.handleDownloadFile(w, r, snapDir, filename)
	}
}

func (h *Handler) handleListSnapshots(w http.ResponseWriter, storePath, backupType, backupID string) {
	dir := filepath.Join(storePath, backupType, backupID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeOK(w, []struct{}{})
		return
	}
	type snap struct {
		Timestamp string `json:"timestamp"`
	}
	var snapshots []snap
	for _, e := range entries {
		if e.IsDir() {
			snapshots = append(snapshots, snap{Timestamp: e.Name()})
		}
	}
	if snapshots == nil {
		snapshots = []snap{}
	}
	writeOK(w, snapshots)
}

func (h *Handler) handleListSnapshot(w http.ResponseWriter, datastorePath, snapDir string) {
	m, err := chunkfmt.ReadManifest(snapDir)
	if err != nil {
		writeErr(w, http.StatusNotFound, "snapshot not found or missing manifest")
		return
	}
	// Fail closed on a tampered manifest (SA-006): verify the HMAC with the
	// datastore's manifest subkey before serving it. Unsigned legacy manifests
	// (no signature) are served as-is for backward compatibility.
	if m.Signature != "" {
		if err := verifyManifest(datastorePath, m); err != nil {
			writeErr(w, http.StatusConflict, "manifest integrity check failed")
			return
		}
	}
	writeOK(w, m)
}

// verifyManifest checks a manifest's HMAC against the datastore's manifest
// subkey (HKDF-derived, separate from the chunk-encryption key — SA-006).
func verifyManifest(datastorePath string, m *chunkfmt.Manifest) error {
	mk, err := chunkfmt.LoadOrCreateMasterKey(datastorePath)
	if err != nil {
		return err
	}
	return chunkfmt.VerifyManifestSignature(m, mk.HMACKey())
}

func (h *Handler) handleDownloadFile(w http.ResponseWriter, r *http.Request, snapDir, filename string) {
	if filepath.Base(filename) != filename || strings.Contains(filename, "..") {
		writeErr(w, http.StatusBadRequest, "invalid filename")
		return
	}
	path := filepath.Join(snapDir, filename)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	http.ServeFile(w, r, path)
}

func (h *Handler) handleDownloadChunk(w http.ResponseWriter, r *http.Request, datastorePath, digest string) {
	// raw=1 serves the on-disk bytes verbatim (sealed: compressed+encrypted) for
	// datastore-to-datastore sync, which copies opaque bytes intact. The default
	// path opens the chunk: decrypt with the datastore key, then decompress.
	raw := r.URL.Query().Get("raw") == "1"
	var (
		cs  *bkp.ChunkStore
		err error
	)
	if raw {
		cs = bkp.NewChunkStore(datastorePath)
	} else {
		cs, err = bkp.NewEncryptedChunkStore(datastorePath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "open datastore key")
			return
		}
	}
	var data []byte
	if raw {
		data, err = cs.GetChunkEncrypted(digest)
	} else {
		data, err = cs.GetChunk(digest)
	}
	if err != nil {
		writeErr(w, http.StatusNotFound, "chunk not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

// callerIdentity returns the authenticated user's ID and admin flag.
func callerIdentity(r *http.Request) (userID string, isAdmin bool) {
	u := auth.CurrentUser(r)
	if u == nil {
		return "", false
	}
	return u.ID, u.Role == "admin"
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
