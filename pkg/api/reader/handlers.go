package reader

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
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
	if storeName == auth.CanaryDatastore {
		uid, _ := callerIdentity(r)
		auth.LogHoneytokenTrip(r, uid, storeName)
	}
	cfg := h.stores.Get(storeName)
	if cfg == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	// Multi-tenant isolation: non-admins may only read datastores they own.
	// Return 404 (not 403) so the existence of other tenants' stores is not
	// disclosed (SA-002). The client still gets the ambiguous 404, but the server
	// logs the real reason so a cross-tenant IDOR probe against the RESTORE/READ
	// surface is visible to the SOC — the datastore handler already does this for
	// its own collection; the reader's identical check was silent (EBS-121, T1530).
	uid, isAdmin := callerIdentity(r)
	if !cfg.AccessibleBy(uid, isAdmin) {
		logCrossTenantDenied(r, uid, storeName)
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

	if len(parts) == 2 {
		if !validSegment(parts[1]) {
			logTraversalReject(r, "invalid path segment")
			writeErr(w, http.StatusBadRequest, "invalid path segment")
			return
		}
		h.handleListGroups(w, cfg.Path, parts[1])
		return
	}

	if len(parts) == 3 {
		if !validSegment(parts[1]) || !validSegment(parts[2]) {
			logTraversalReject(r, "invalid path segment")
			writeErr(w, http.StatusBadRequest, "invalid path segment")
			return
		}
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

	// Defense-in-depth path-traversal guard (SA-023 / EBS-94). net/http already
	// cleans request paths, but reader safety must not depend on the framework:
	// each user-controlled segment must match a strict allow-list (no '.', '..',
	// or separators), and the resolved snapshot dir must stay inside the
	// datastore root.
	if !validSegment(backupType) || !validSegment(backupID) || !validSegment(timestamp) {
		logTraversalReject(r, "invalid path segment")
		writeErr(w, http.StatusBadRequest, "invalid path segment")
		return
	}

	snapDir := filepath.Join(cfg.Path, backupType, backupID, timestamp)
	if !withinRoot(cfg.Path, snapDir) {
		// Distinct from the per-segment traversal reject above: the individual
		// segments passed validSegment, but the JOINED+resolved path still landed
		// outside the datastore root (the path-confinement backstop, SA-023/EBS-94).
		// Emit reader.path_denied so this confinement failure is greppable on its
		// own — it is a higher-order escape than a literal ".." in one segment.
		logPathDenied(r, "resolved path escapes datastore root")
		writeErr(w, http.StatusBadRequest, "invalid path")
		return
	}

	if filename == "" {
		h.handleListSnapshot(w, cfg.Path, snapDir)
	} else {
		h.handleDownloadFile(w, r, snapDir, filename)
	}
}

// validSegment allows a single backup-path component: ASCII letters, digits, and
// the punctuation that legitimately appears in backup IDs and RFC3339 timestamps
// ('-', '_', '.', ':', '+'). It rejects empty input, any path separator, and the
// "." / ".." traversal segments outright (SA-023 / EBS-94).
func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '-' || c == '_' || c == '.' || c == ':' || c == '+':
		default:
			return false
		}
	}
	return true
}

// withinRoot reports whether target resolves to a location at or below root.
func withinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// handleListGroups answers GET /api/reader/{store}/{type} with the backup IDs
// filed under that type: a plain JSON array of strings, which is what the
// Eight.ly client's ListGroups parses (EOS-2408). It reads one directory and
// never descends into a group or the chunk store (EBS-178).
func (h *Handler) handleListGroups(w http.ResponseWriter, storePath, backupType string) {
	groups := []string{}
	entries, err := os.ReadDir(filepath.Join(storePath, backupType))
	if err == nil {
		for _, e := range entries {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && validSegment(e.Name()) {
				groups = append(groups, e.Name())
			}
		}
	}
	writeOK(w, groups)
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
	f, err := os.Open(filepath.Join(snapDir, "index.json"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "snapshot not found or missing manifest")
		return
	}
	defer f.Close()

	// Pass 1: parse and validate JSON structure without materializing Files in
	// memory, so even a multi-million-file manifest uses O(1) RAM (EBS-248).
	m, filesNonNull, err := chunkfmt.StreamManifestReader(bufio.NewReaderSize(f, 64<<10), nil)
	if err != nil {
		writeErr(w, http.StatusNotFound, "snapshot not found or missing manifest")
		return
	}
	// Fail closed on a tampered manifest (SA-006): verify the HMAC with the
	// datastore's manifest subkey before serving it. Unsigned legacy manifests
	// (no signature) are served as-is for backward compatibility — UNLESS strict
	// mode (require_signed_manifests, EBS-126) is on, in which case an unsigned
	// manifest is rejected too (RR-06).
	if err := verifyManifestStream(datastorePath, f, m, filesNonNull); err != nil {
		writeErr(w, http.StatusConflict, "manifest integrity check failed")
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read manifest")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"success":true,"data":`))
	_, _ = io.CopyBuffer(w, f, make([]byte, 64<<10))
	_, _ = w.Write([]byte("}\n"))
}

// verifyManifestStream applies the read-time signature policy to a manifest in
// O(1) RAM, checking its HMAC against the datastore's manifest subkey
// (HKDF-derived, separate from the chunk-encryption key — SA-006) and honoring
// strict mode (EBS-126).
func verifyManifestStream(datastorePath string, f *os.File, m *chunkfmt.Manifest, filesNonNull bool) error {
	mk, err := chunkfmt.LoadOrCreateMasterKey(datastorePath)
	if err != nil {
		return err
	}
	iterFiles := func(emit func(chunkfmt.ManifestFile) error) error {
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return serr
		}
		_, _, rerr := chunkfmt.StreamManifestReader(bufio.NewReaderSize(f, 64<<10), emit)
		return rerr
	}
	return chunkfmt.EnforceManifestSignatureStream(m, filesNonNull, iterFiles, mk.HMACKey(), chunkfmt.RequireSignedManifests())
}

func (h *Handler) handleDownloadFile(w http.ResponseWriter, r *http.Request, snapDir, filename string) {
	if filepath.Base(filename) != filename || strings.Contains(filename, "..") {
		logTraversalReject(r, "invalid filename")
		writeErr(w, http.StatusBadRequest, "invalid filename")
		return
	}
	if filename != "index.json" && !session.ValidSealedBlobName(filename) && !session.ValidSealedIndexName(filename) {
		if info, err := os.Stat(filepath.Join(snapDir, session.SealedHeaderFile)); err == nil && !info.IsDir() {
			writeErr(w, http.StatusBadRequest, "this backup is sealed; its files are listed by the agent that made it")
			return
		}
	}
	path := filepath.Join(snapDir, filename)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	http.ServeFile(w, r, path)
}

func (h *Handler) handleDownloadChunk(w http.ResponseWriter, r *http.Request, datastorePath, digest string) {
	if !bkp.ValidDigest(digest) {
		writeErr(w, http.StatusBadRequest, "not a chunk digest")
		return
	}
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
		// Checked against its digest: a chunk file holding another chunk's
		// valid bytes opens cleanly but is the wrong data.
		data, err = cs.GetChunkVerified(digest)
	}
	if err != nil {
		// Only a chunk that is not there is "not found". One that is there but
		// fails to decrypt or decompress is damaged, and saying so sends the
		// owner to Verify, which can repair it from a remote copy.
		if errors.Is(err, fs.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "chunk not found")
			return
		}
		log.Printf("[reader] chunk %s in %s is damaged: %v", digest, filepath.Base(datastorePath), err)
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("chunk %.12s is damaged; run Verify on the datastore to repair it from a remote copy or list what it affects", digest))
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

// logTraversalReject emits the path-traversal detection event. A literal ".."
// or separator in a restore path is never legitimate, so this is a
// high-fidelity attack signal (T1083 / SA-023).
func logTraversalReject(r *http.Request, reason string) {
	uid, _ := callerIdentity(r)
	if uid == "" {
		uid = "anon"
	}
	log.Printf("[SECURITY] reader.path_traversal_rejected user=%s ip=%s method=%s path=%s reason=%q",
		uid, clientIPOf(r), r.Method, r.URL.Path, reason)
}

// logPathDenied emits the path-confinement detection event for the withinRoot
// backstop: every segment was individually valid, but the joined+resolved path
// escaped the datastore root. Distinct from reader.path_traversal_rejected so the
// confinement failure (a higher-order escape) is greppable on its own (EBS-121).
func logPathDenied(r *http.Request, reason string) {
	uid, _ := callerIdentity(r)
	if uid == "" {
		uid = "anon"
	}
	log.Printf("[SECURITY] reader.path_denied user=%s ip=%s method=%s path=%s reason=%q",
		uid, clientIPOf(r), r.Method, r.URL.Path, reason)
}

// logCrossTenantDenied emits the multi-tenant IDOR detection event for the reader
// surface: a non-owner reached for another tenant's datastore. The client gets the
// ambiguous 404 (SA-002, existence not leaked); the server records the real reason
// so an IDOR probe against restore/read is visible to the SOC (EBS-121 / T1530).
// Mirrors pkg/api/datastore/handlers.go:logCrossTenantDenied.
func logCrossTenantDenied(r *http.Request, uid, datastore string) {
	if uid == "" {
		uid = "anon"
	}
	log.Printf("[SECURITY] authz.cross_tenant_denied user=%s datastore=%q method=%s path=%s reason=%q",
		uid, datastore, r.Method, r.URL.Path, "non-owner access to datastore")
}

// clientIPOf returns the transport peer IP without the port.
func clientIPOf(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}
