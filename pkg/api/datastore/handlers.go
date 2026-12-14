package datastore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/watchdog"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/apierr"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

type Handler struct {
	mgr    *ds.Manager
	cfgMgr *cfg.Manager
	active bkp.ActiveSessions // in-flight sessions, so manual GC/prune skip live data (EBS-107)

	// ownerName turns a datastore's owner (a user ID) into the name the Content
	// tab shows; nil or an unknown ID shows no owner.
	ownerName func(userID string) string

	// The copy engines, swappable so tests can fail a single snapshot.
	pushToRemote    func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error)
	pullFromRemote  func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error)
	pushToCloud     func(ctx context.Context, path string, t cloud.Target, progress func(int, int, string)) (*cloud.PushResult, error)
	importFromCloud func(ctx context.Context, path string, t cloud.Target, mk chunkfmt.MasterKey, progress func(int, int, string)) (*cloud.ImportResult, error)

	// Recovery key confirmation challenges and per-datastore rate limiter (EBS-240).
	recoveryChallenges     *bkp.RecoveryKeyChallengeStore
	recoveryConfirmLimiter *bkp.RecoveryKeyConfirmLimiter
	now                    func() time.Time

	// runRecoveryCheck starts a test restore at once (the scheduler's), set
	// in main once the scheduler exists.
	runRecoveryCheck func(ds.Config) bool
}

// NewHandler builds the datastore handler. active supplies the in-flight upload
// sessions so the manual GC/prune endpoints never delete a backup still
// uploading (EBS-107); it may be nil only in tests.
func NewHandler(mgr *ds.Manager, cfgMgr *cfg.Manager, active bkp.ActiveSessions) *Handler {
	return &Handler{
		mgr: mgr, cfgMgr: cfgMgr, active: active,
		pushToRemote: func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error) {
			return syncengine.RunPush(path, c, remoteDS, progress)
		},
		pullFromRemote: func(path string, c *syncengine.Client, remoteDS string, progress func(int, int, string)) (*syncengine.SyncResult, error) {
			return syncengine.RunSync(path, c, remoteDS, progress)
		},
		pushToCloud:            cloud.PushDatastore,
		importFromCloud:        cloud.ImportDatastore,
		recoveryChallenges:     bkp.NewRecoveryKeyChallengeStore(),
		recoveryConfirmLimiter: bkp.NewRecoveryKeyConfirmLimiter(),
		now:                    time.Now,
	}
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

// caller returns the authenticated user's ID and whether they are an admin.
func caller(r *http.Request) (userID string, isAdmin bool) {
	u := auth.CurrentUser(r)
	if u == nil {
		return "", false
	}
	return u.ID, u.Role == "admin"
}

// authorizedGet fetches a datastore and enforces per-datastore ownership.
// Returns nil after writing a 404 if the store is missing or the caller may not
// access it (404, not 403, to avoid leaking which datastores exist — SA-002).
func (h *Handler) authorizedGet(w http.ResponseWriter, r *http.Request, name string) *ds.Config {
	// Honeytoken tripwire: the reserved canary name is never a legitimate
	// target. Trip it before the existence check so a probe is caught whether or
	// not the canary store exists (SECURITY honeytoken).
	if name == auth.CanaryDatastore {
		uid, _ := caller(r)
		auth.LogHoneytokenTrip(r, uid, name)
	}
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return nil
	}
	uid, isAdmin := caller(r)
	if !c.AccessibleBy(uid, isAdmin) {
		// Cross-tenant access attempt. The client still gets the ambiguous 404
		// (SA-002, existence not leaked); the server logs the real reason so a
		// multi-tenant IDOR probe is visible to the SOC (T1530).
		logCrossTenantDenied(r, uid, name)
		writeErr(w, http.StatusNotFound, "datastore not found")
		return nil
	}
	return c
}

// logCrossTenantDenied emits the multi-tenant IDOR detection event.
func logCrossTenantDenied(r *http.Request, uid, datastore string) {
	if uid == "" {
		uid = "anon"
	}
	log.Printf("[SECURITY] authz.cross_tenant_denied user=%s datastore=%q method=%s path=%s reason=%q",
		uid, datastore, r.Method, r.URL.Path, "non-owner access to datastore")
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		uid, isAdmin := caller(r)
		all := h.mgr.List()
		out := make([]ds.Config, 0, len(all))
		for i := range all {
			if all[i].AccessibleBy(uid, isAdmin) {
				out = append(out, all[i])
			}
		}
		writeOK(w, out)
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
		owner, _ := caller(r)
		c, err := h.mgr.Create(req.Name, req.Path, req.Comment, owner)
		if err != nil {
			// ErrCreateDir / ErrSaveConfig are server-side filesystem failures —
			// the real, path-bearing error is already logged inside Create, so
			// the client gets a 500 with the sanitized sentinel text (no path).
			// The validation sentinels are pure caller input and are safe to
			// surface verbatim at 400 (EBS-127 / EBS-128).
			if errors.Is(err, ds.ErrCreateDir) || errors.Is(err, ds.ErrSaveConfig) {
				apierr.WriteError(w, r, http.StatusInternalServerError, err.Error(), nil)
			} else {
				apierr.WriteError(w, r, http.StatusBadRequest, err.Error(), nil)
			}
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
	case "gc-accept":
		h.handleGCAccept(w, r, name)
	case "verify":
		h.handleVerify(w, r, name)
	case "tasks":
		h.handleTasks(w, r, name)
	case "cloud-push":
		h.handleCloudPush(w, r, name)
	case "cloud-import":
		h.handleCloudImport(w, r, name)
	case "recovery-key":
		switch subName {
		case "":
			h.handleRecoveryKey(w, r, name)
		case "challenge":
			h.handleRecoveryKeyChallenge(w, r, name)
		case "confirm":
			h.handleRecoveryKeyConfirm(w, r, name)
		default:
			writeErr(w, http.StatusNotFound, "unknown resource: recovery-key/"+subName)
		}
	case "recovery-check":
		h.handleRecoveryCheckNow(w, r, name)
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
		c := h.authorizedGet(w, r, name)
		if c == nil {
			return
		}
		writeOK(w, c)
	case http.MethodDelete:
		if err := h.mgr.Delete(name); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete datastore", err)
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
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	status, err := ds.GetStatus(c.Path)
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "GetStatus", err)
		return
	}
	writeOK(w, status)
}

// SetOwnerNames gives the handler the user store's lookup, so the Content tab
// names each group's real owner.
func (h *Handler) SetOwnerNames(fn func(userID string) string) { h.ownerName = fn }

func (h *Handler) handleContent(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	groups, err := ds.ListContent(c.Path)
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "ListContent", err)
		return
	}
	owner := ""
	if h.ownerName != nil && c.Owner != "" {
		owner = h.ownerName(c.Owner)
	}
	now := time.Now()
	for i := range groups {
		groups[i].Owner = owner
		last := groups[i].LastBackup
		groups[i].Overdue = !last.IsZero() && now.Sub(last) > watchdog.DefaultThreshold
	}
	writeOK(w, groups)
}

func (h *Handler) handleOptions(w http.ResponseWriter, r *http.Request, name string) {
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeOK(w, optionsResponse(*c))
	case http.MethodPut:
		// Every field is a pointer so an omitted field means "leave it alone".
		// Comment used to be a plain string, so a body of {"removable":true}
		// decoded it as "" and silently blanked the user's comment (EBS-148).
		var req struct {
			Comment   *string `json:"comment"`
			Removable *bool   `json:"removable"`
			// CleanupSchedule is how often the built-in cleanup runs (EBS-189).
			CleanupSchedule *string `json:"cleanup_schedule"`
			// RecoveryCheck is how often the built-in recovery check runs (EBS-240).
			RecoveryCheck *string `json:"recovery_check"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if req.CleanupSchedule != nil && !ds.ValidSchedule(*req.CleanupSchedule) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid cleanup schedule %q: must be one of %s",
				*req.CleanupSchedule, strings.Join(ds.Schedules, ", ")))
			return
		}
		if req.RecoveryCheck != nil && !ds.ValidRecoveryCheck(*req.RecoveryCheck) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid recovery check schedule %q: must be %s or one of %s",
				*req.RecoveryCheck, ds.RecoveryCheckOff, strings.Join(ds.Schedules, ", ")))
			return
		}
		// Any option can change what the next cleanup would do (a disk now
		// removable, a different cadence), so the datastore counts as changed.
		bkp.MarkChanged(c.Path)
		// One call, one save: chaining two updates could commit the comment and
		// then fail on removable, leaving the datastore half-updated.
		updated, err := h.mgr.UpdateOptions(name, req.Comment, req.Removable, req.CleanupSchedule, req.RecoveryCheck)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not update datastore options", err)
			return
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
		"name":             c.Name,
		"path":             c.Path,
		"comment":          c.Comment,
		"created_at":       c.CreatedAt,
		"removable":        c.Removable,
		"cleanup_schedule": c.EffectiveCleanupSchedule(),
		"recovery_check":   c.EffectiveRecoveryCheck(),
		"last_seen":        c.LastSeen,
		"mounted":          ds.IsMountpoint(c.Path),
	}
}

func (h *Handler) handlePermissions(w http.ResponseWriter, r *http.Request, name string) {
	c := h.authorizedGet(w, r, name)
	if c == nil {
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create permission", err)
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

// serverErr logs the real error server-side and returns a generic message at the
// given code (5xx/502), so internal details never leak to clients (SA-027 / EBS-98).
func serverErr(w http.ResponseWriter, code int, where string, err error) {
	log.Printf("[datastore] %s: %v", where, err)
	msg := "internal server error"
	if code == http.StatusBadGateway {
		msg = "upstream request failed"
	}
	writeErr(w, code, msg)
}
