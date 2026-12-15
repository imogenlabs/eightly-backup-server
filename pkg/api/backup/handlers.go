package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/apierr"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

// ingestSem bounds how many chunk/index/blob uploads may be in flight at once.
// Each in-flight upload can hold up to 128 MiB resident (index/blob) or 4 MiB
// (chunk), so without a cap N concurrent clients multiply directly into the heap
// (EBS-116). At 32 slots the 128 MiB-class worst case is a ~4 GiB ceiling;
// over-cap requests are shed with 503 + Retry-After rather than queued
// unboundedly. The semaphore is process-global (one EBS server, many sessions).
const maxConcurrentIngest = 32

var ingestSem = make(chan struct{}, maxConcurrentIngest)

// acquireIngest takes an ingest slot or, if the server is saturated, returns
// false after telling the client to retry. The bool gates the upload body read.
func acquireIngest(w http.ResponseWriter, r *http.Request) bool {
	select {
	case ingestSem <- struct{}{}:
		return true
	case <-r.Context().Done():
		writeErr(w, http.StatusRequestTimeout, "request cancelled")
		return false
	default:
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusServiceUnavailable, "server busy, retry")
		return false
	}
}

func releaseIngest() { <-ingestSem }

type Handler struct {
	sessions *session.SessionManager
	stores   *ds.Manager
}

func NewHandler(sessions *session.SessionManager, stores *ds.Manager) *Handler {
	return &Handler{sessions: sessions, stores: stores}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/backup", h.handleCreate)
	mux.HandleFunc("/api/backup/known-chunks/", h.handleKnownChunks)
	mux.HandleFunc("/api/backup/", h.handleRouter)
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Store      string `json:"store"`
		BackupType string `json:"backup_type"`
		BackupID   string `json:"backup_id"`
		BackupTime string `json:"backup_time"`
		PathFormat int    `json:"path_format"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.PathFormat != 0 && req.PathFormat != chunkfmt.PathFormatEscaped && !session.IsSealedPathFormat(req.PathFormat) {
		writeErr(w, http.StatusBadRequest, "unsupported path_format")
		return
	}

	if !h.canAccessStore(r, req.Store) {
		// 404 to avoid disclosing datastores the caller does not own (SA-002).
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	bt, err := time.Parse(time.RFC3339, req.BackupTime)
	if err != nil {
		if chunkfmt.IsSealedPathFormat(req.PathFormat) {
			writeErr(w, http.StatusBadRequest, "sealed backup requires a valid RFC 3339 backup_time")
			return
		}
		bt = time.Now().UTC()
	}

	// Attribute the session to the authenticated user so the per-user concurrency
	// cap applies (EBS-115). canAccessStore above already proved a user exists.
	owner := ""
	if u := auth.CurrentUser(r); u != nil {
		owner = u.ID
	}

	sess, err := h.sessions.CreateForOwner(req.Store, req.BackupType, req.BackupID, bt, owner)
	if err != nil {
		// Over the concurrency cap maps to 429 so clients can back off (EBS-115);
		// everything else (bad type/id, missing store) is a 400.
		if errors.Is(err, session.ErrTooManySessions) {
			apierr.WriteError(w, r, http.StatusTooManyRequests, "too many concurrent backup sessions; retry shortly", nil)
			return
		}
		if errors.Is(err, session.ErrSnapshotExists) {
			apierr.WriteError(w, r, http.StatusConflict, "a backup with this type, id and time already exists or is being uploaded", nil)
			return
		}
		apierr.WriteError(w, r, http.StatusBadRequest, "could not start backup session", err)
		return
	}
	sess.PathFormat = req.PathFormat
	writeOK(w, sess)
}

func (h *Handler) handleRouter(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/backup/")
	parts := strings.SplitN(rest, "/", 2)
	sessionID := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}

	if sessionID == "" {
		writeErr(w, http.StatusBadRequest, "session ID required")
		return
	}

	if r.Method == http.MethodDelete && action == "" {
		h.handleCancel(w, r, sessionID)
		return
	}

	session := h.sessions.Get(sessionID)
	if session == nil {
		writeErr(w, http.StatusNotFound, "session not found or expired")
		return
	}

	// Enforce datastore ownership on every session action (SA-002): a caller
	// may only operate on a session bound to a datastore they can access.
	if !h.canAccessStore(r, session.Store) {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	// Uploads are refused once Finish has started, and Finish waits for any
	// upload already admitted, so nothing lands after the manifest is built
	// (EBS-209). The chunk check enters the same gate itself, once its request
	// has been read, so a slow request body never holds a finish up.
	switch action {
	case "chunk", "blob", "fixed-index", "dynamic-index":
		if !session.BeginWrite() {
			writeErr(w, http.StatusConflict, "this backup is being finished")
			return
		}
		defer session.EndWrite()
	}

	switch action {
	case "chunk":
		h.handleUploadChunk(w, r, session)
	case "blob":
		h.handleUploadBlob(w, r, session)
	case "fixed-index":
		h.handleUploadFile(w, r, session, ".fidx")
	case "dynamic-index":
		h.handleUploadFile(w, r, session, ".didx")
	case "check-chunks":
		h.handleCheckChunks(w, r, session)
	case "finish":
		h.handleFinish(w, r, sessionID)
	default:
		writeErr(w, http.StatusNotFound, "unknown action: "+action)
	}
}

func (h *Handler) handleUploadChunk(w http.ResponseWriter, r *http.Request, session *session.BackupSession) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	digest := bkp.NormalizeDigest(r.Header.Get("X-Chunk-Digest"))
	if digest == "" {
		digest = bkp.NormalizeDigest(r.URL.Query().Get("digest"))
	}
	if digest == "" {
		writeErr(w, http.StatusBadRequest, "X-Chunk-Digest header or digest query param required")
		return
	}

	if !acquireIngest(w, r) {
		return
	}
	defer releaseIngest()

	limited := http.MaxBytesReader(w, r.Body, 4*1024*1024)
	data, err := io.ReadAll(limited)
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "chunk too large (max 4MB)")
		return
	}

	cfg := h.stores.Get(session.Store)
	if cfg == nil {
		writeErr(w, http.StatusInternalServerError, "datastore not found")
		return
	}

	// Default ingest path: chunks are encrypted at rest with the datastore's
	// master key (SA-004). The store loads/creates the key on first use.
	cs, err := bkp.NewEncryptedChunkStore(cfg.Path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open datastore key")
		return
	}

	// X-Chunk-Mode tells the server what the uploaded body is. Both accepted
	// modes hash-verify the plaintext against the claimed digest BEFORE storing,
	// so a client can never seed a digest with junk (SA-005). The server itself
	// compresses+encrypts before the chunk hits disk.
	//   plain      (default) body is the plaintext  -> verify SHA256(body)==digest
	//   compressed body is zstd(plaintext)          -> decompress, verify
	// The pre-encryption "encrypted"/"raw" upload modes were removed: they stored
	// client bytes unverified, which is the SA-005 poisoning vector. Encryption is
	// now done server-side from verified plaintext.
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Chunk-Mode")))
	if mode == "" {
		mode = "plain"
	}
	var dup bool
	switch mode {
	case "plain":
		dup, err = cs.PutChunk(digest, data)
	case "compressed":
		dup, err = cs.PutChunkVerified(digest, data)
	default:
		writeErr(w, http.StatusBadRequest, "unsupported X-Chunk-Mode: "+mode+" (use plain or compressed)")
		return
	}
	if err != nil {
		writeChunkStoreError(w, r, err)
		return
	}

	session.IncrChunks()
	writeOK(w, map[string]interface{}{
		"digest":    digest,
		"size":      len(data),
		"duplicate": dup,
	})
}

func (h *Handler) handleUploadBlob(w http.ResponseWriter, r *http.Request, sess *session.BackupSession) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	filename := r.URL.Query().Get("filename")
	if !validFilename(filename, ".blob") {
		writeErr(w, http.StatusBadRequest, "invalid blob filename")
		return
	}
	var maxSize int64 = 128 * 1024 * 1024
	if session.IsSealedPathFormat(sess.PathFormat) {
		if !session.ValidSealedBlobName(filename) {
			writeErr(w, http.StatusBadRequest, "invalid blob filename for sealed backup")
			return
		}
		if filename == session.SealedHeaderFile {
			maxSize = session.MaxSealedHeaderBytes
		}
		if !sess.ReserveIndex(filename) {
			writeErr(w, http.StatusConflict, "blob "+filename+" already uploaded in this session")
			return
		}
		if !h.saveFile(w, r, sess, filename, maxSize) {
			sess.ReleaseIndex(filename)
		}
		return
	}
	if session.ValidSealedBlobName(filename) {
		writeErr(w, http.StatusBadRequest, "invalid blob filename")
		return
	}
	h.saveFile(w, r, sess, filename, maxSize)
}

func (h *Handler) handleUploadFile(w http.ResponseWriter, r *http.Request, sess *session.BackupSession, ext string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	filename := r.URL.Query().Get("filename")
	if session.IsSealedPathFormat(sess.PathFormat) {
		if ext != ".didx" || !session.ValidSealedIndexNameForFormat(filename, sess.PathFormat) {
			writeErr(w, http.StatusBadRequest, "invalid index filename for sealed backup")
			return
		}
	} else if !validFilename(filename, ext) || session.ValidSealedIndexName(filename) {
		writeErr(w, http.StatusBadRequest, "invalid filename (must end with "+ext+")")
		return
	}
	// Two files under one name would silently replace each other, and the backup
	// would still report success (EBS-203).
	if !sess.ReserveIndex(filename) {
		writeErr(w, http.StatusConflict, "index "+filename+" already uploaded in this session")
		return
	}
	if !h.saveFile(w, r, sess, filename, 128*1024*1024) {
		sess.ReleaseIndex(filename)
	}
}

// saveFile reports whether the file was stored.
func (h *Handler) saveFile(w http.ResponseWriter, r *http.Request, session *session.BackupSession, filename string, maxSize int64) bool {
	if !acquireIngest(w, r) {
		return false
	}
	defer releaseIngest()

	// Stream the body straight to disk rather than io.ReadAll-ing it into RAM.
	// Index blobs are up to 128 MiB; buffering them fully meant N concurrent
	// uploads pinned N×128 MiB of heap (EBS-116). io.Copy streams in 32 KiB
	// chunks, and MaxBytesReader still caps the total so an oversize body is
	// rejected mid-stream.
	limited := http.MaxBytesReader(w, r.Body, maxSize)

	dest := filepath.Join(session.SnapDir, filename)
	tmp := dest + ".tmp"
	written, err := streamFileAtomic(tmp, dest, limited)
	if err != nil {
		// MaxBytesReader signals an over-limit body via *http.MaxBytesError.
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			os.Remove(tmp)
			writeErr(w, http.StatusRequestEntityTooLarge, "file too large")
			return false
		}
		os.Remove(tmp)
		serverErr(w, "streamFileAtomic", err)
		return false
	}

	writeOK(w, map[string]interface{}{
		"filename": filename,
		"size":     written,
	})
	return true
}

func (h *Handler) handleFinish(w http.ResponseWriter, r *http.Request, sessionID string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	m, err := h.sessions.Finish(sessionID)
	if errors.Is(err, session.ErrSnapshotExists) {
		writeErr(w, http.StatusConflict, "a finished backup already exists for this snapshot")
		return
	}
	if errors.Is(err, session.ErrFinishing) {
		writeErr(w, http.StatusConflict, "this backup is already being finished")
		return
	}
	if errors.Is(err, session.ErrSessionGone) {
		writeErr(w, http.StatusNotFound, "session not found or expired")
		return
	}
	if errors.Is(err, session.ErrUploadsBusy) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, session.ErrIncompleteSealed) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		serverErr(w, "session.Finish", err)
		return
	}
	writeOK(w, m)
}

func (h *Handler) handleCancel(w http.ResponseWriter, r *http.Request, sessionID string) {
	if session := h.sessions.Get(sessionID); session != nil && !h.canAccessStore(r, session.Store) {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	if err := h.sessions.Cancel(sessionID); err != nil {
		if errors.Is(err, session.ErrFinishing) {
			writeErr(w, http.StatusConflict, "this backup is being finished and can no longer be cancelled")
			return
		}
		if errors.Is(err, session.ErrUploadsBusy) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, session.ErrSessionGone) {
			writeErr(w, http.StatusNotFound, "session not found or expired")
			return
		}
		apierr.WriteError(w, r, http.StatusBadRequest, "could not cancel session", err)
		return
	}
	writeOK(w, nil)
}

func (h *Handler) handleKnownChunks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// Path: /api/backup/known-chunks/{store}/{type}/{id}
	rest := strings.TrimPrefix(r.URL.Path, "/api/backup/known-chunks/")
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		writeErr(w, http.StatusBadRequest, "path must be /api/backup/known-chunks/{store}/{type}/{id}")
		return
	}
	storeName, backupType, backupID := parts[0], parts[1], parts[2]

	cfg := h.stores.Get(storeName)
	if cfg == nil {
		writeErr(w, http.StatusNotFound, "datastore not found: "+storeName)
		return
	}
	if !h.canAccessStore(r, storeName) {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	// Find the latest snapshot: scan {datastore}/{type}/{id}/ for newest timestamp dir
	groupDir := filepath.Join(cfg.Path, backupType, backupID)
	entries, err := os.ReadDir(groupDir)
	if err != nil {
		// No previous backups — return empty array
		writeOK(w, []string{})
		return
	}

	var latestDir string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if latestDir == "" || e.Name() > latestDir {
			latestDir = e.Name()
		}
	}
	if latestDir == "" {
		writeOK(w, []string{})
		return
	}

	// Read all .fidx and .didx files in the snapshot, extract chunk digests
	snapDir := filepath.Join(groupDir, latestDir)
	snapEntries, err := os.ReadDir(snapDir)
	if err != nil {
		writeOK(w, []string{})
		return
	}

	digestSet := make(map[string]struct{})
	for _, e := range snapEntries {
		name := e.Name()
		if !strings.HasSuffix(name, ".fidx") && !strings.HasSuffix(name, ".didx") {
			continue
		}
		indexPath := filepath.Join(snapDir, name)
		f, err := os.Open(indexPath)
		if err != nil {
			continue
		}
		if strings.HasSuffix(name, ".fidx") {
			_, digests, err := bkp.ReadFixedIndex(f)
			f.Close()
			if err != nil {
				continue
			}
			for _, d := range digests {
				digestSet[fmt.Sprintf("%x", d)] = struct{}{}
			}
		} else {
			// EOS-2453: an OS box's index has no header; ParseDynamicIndex reads both.
			data, rerr := io.ReadAll(f)
			f.Close()
			if rerr != nil {
				continue
			}
			entries, err := chunkfmt.ParseDynamicIndex(data)
			if err != nil {
				continue
			}
			for _, e := range entries {
				digestSet[fmt.Sprintf("%x", e.Digest)] = struct{}{}
			}
		}
	}

	result := make([]string, 0, len(digestSet))
	for d := range digestSet {
		result = append(result, d)
	}
	writeOK(w, result)
}

func (h *Handler) handleCheckChunks(w http.ResponseWriter, r *http.Request, session *session.BackupSession) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Digests []string `json:"digests"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	cfg := h.stores.Get(session.Store)
	if cfg == nil {
		writeErr(w, http.StatusInternalServerError, "datastore not found")
		return
	}

	// Marking chunks in use is only right while this upload can still publish
	// an index for them, so it is admitted like an upload: refused once Finish
	// has begun or the session is gone. The request is already read, so the
	// gate is held only for the checks themselves.
	if !session.BeginWrite() {
		writeErr(w, http.StatusConflict, "this backup is being finished")
		return
	}
	defer session.EndWrite()

	cs := bkp.NewChunkStore(cfg.Path)
	var existing, missing []string
	for _, digest := range req.Digests {
		d := bkp.NormalizeDigest(digest)
		// The client will not send a chunk it is told is here, so the chunk is
		// marked in use: GC keeps it until this upload's index arrives.
		if cs.MarkInUse(d, session.CreatedAt) {
			existing = append(existing, d)
		} else {
			missing = append(missing, d)
		}
	}

	if existing == nil {
		existing = []string{}
	}
	if missing == nil {
		missing = []string{}
	}

	writeOK(w, map[string]interface{}{
		"existing": existing,
		"missing":  missing,
	})
}

// canAccessStore reports whether the authenticated caller may back up to the
// named datastore: admins may access all; non-admins only datastores they own
// (SA-002). A missing datastore returns false.
func (h *Handler) canAccessStore(r *http.Request, storeName string) bool {
	cfg := h.stores.Get(storeName)
	if cfg == nil {
		return false
	}
	u := auth.CurrentUser(r)
	if u == nil {
		return false
	}
	return cfg.AccessibleBy(u.ID, u.Role == "admin")
}

func validFilename(name, requiredExt string) bool {
	if name == "" {
		return false
	}
	if filepath.Base(name) != name {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	if requiredExt != "" && !strings.HasSuffix(name, requiredExt) {
		return false
	}
	return true
}

// streamFileAtomic copies src into a fresh temp file, fsyncs it, and renames it
// into place, returning the number of bytes written. It never buffers the whole
// body in memory (EBS-116). A write/copy error leaves only the temp file, which
// the caller removes.
func streamFileAtomic(tmp, dest string, src io.Reader) (int64, error) {
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(f, src)
	if copyErr != nil {
		f.Close()
		return n, copyErr
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return n, err
	}
	if err := f.Close(); err != nil {
		return n, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return n, err
	}
	return n, nil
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
// client (SA-027 / EBS-98).
func serverErr(w http.ResponseWriter, where string, err error) {
	log.Printf("[backup] %s: %v", where, err)
	writeErr(w, http.StatusInternalServerError, "internal server error")
}

// writeChunkStoreError answers a chunk the datastore could not take. A full or
// failing disk is the server's fault, so it says so (and in words a person can
// act on) instead of the 400 "could not store chunk" a bad upload gets. The
// public text carries no path; the full error still goes to the server log.
func writeChunkStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		apierr.WriteError(w, r, http.StatusInsufficientStorage, "the backup server is out of space for this datastore", err)
	case errors.Is(err, syscall.EIO):
		apierr.WriteError(w, r, http.StatusInternalServerError, "the backup server's datastore disk returned an input/output error", err)
	case errors.Is(err, syscall.EROFS):
		apierr.WriteError(w, r, http.StatusInternalServerError, "the backup server's datastore is read-only", err)
	default:
		apierr.WriteError(w, r, http.StatusBadRequest, "could not store chunk", err)
	}
}
