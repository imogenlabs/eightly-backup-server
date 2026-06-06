package datastore

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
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

func (h *Handler) handlePruneGC(w http.ResponseWriter, r *http.Request, dsName, jobName string) {
	c := h.mgr.Get(dsName)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	jm, err := ds.NewJobManager(dsName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeOK(w, jm.PruneGC.List())
	case http.MethodPost:
		var job ds.PruneGCJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		created, err := jm.PruneGC.Create(job)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, created)
	case http.MethodDelete:
		if jobName == "" {
			writeErr(w, http.StatusBadRequest, "job name required")
			return
		}
		if err := jm.PruneGC.Delete(jobName); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleSyncJobs(w http.ResponseWriter, r *http.Request, dsName, jobName string) {
	c := h.mgr.Get(dsName)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}

	// /sync-jobs/{jobName}/run — trigger an immediate sync.
	if parts := strings.SplitN(jobName, "/", 2); len(parts) == 2 && parts[1] == "run" {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		h.runSyncJob(w, *c, parts[0])
		return
	}

	jm, err := ds.NewJobManager(dsName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeOK(w, jm.SyncJobs.List())
	case http.MethodPost:
		var job ds.SyncJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		created, err := jm.SyncJobs.Create(job)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, created)
	case http.MethodPut:
		if jobName == "" {
			writeErr(w, http.StatusBadRequest, "job name required")
			return
		}
		var job ds.SyncJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		job.Name = jobName
		updated, err := jm.SyncJobs.Update(jobName, job)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, updated)
	case http.MethodDelete:
		if jobName == "" {
			writeErr(w, http.StatusBadRequest, "job name required")
			return
		}
		if err := jm.SyncJobs.Delete(jobName); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// runSyncJob resolves the job's remote, builds a token-authed + fingerprint-
// pinned client, and pulls missing snapshots into the local datastore. Progress
// is tracked as a "sync" task; the synchronous response carries the result.
func (h *Handler) runSyncJob(w http.ResponseWriter, c ds.Config, jobName string) {
	jm, err := ds.NewJobManager(c.Name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var job *ds.SyncJob
	for _, j := range jm.SyncJobs.List() {
		if j.Name == jobName {
			jc := j
			job = &jc
			break
		}
	}
	if job == nil {
		writeErr(w, http.StatusNotFound, "sync job not found")
		return
	}
	remote := h.cfgMgr.Remotes.Get(job.Remote)
	if remote == nil {
		writeErr(w, http.StatusBadRequest, "sync job references remote '"+job.Remote+"', which is not configured")
		return
	}
	if remote.Token == "" {
		writeErr(w, http.StatusBadRequest, "remote '"+remote.Name+"' has no API token — add one in Configuration > Remotes before syncing")
		return
	}

	client := syncengine.NewClient(remote.Host, remote.Port, remote.Token, remote.Fingerprint, syncengine.ParseRate(job.BandwidthLimit))
	t := tasks.Default.Start(c.Name, "sync", time.Now())
	progress := func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	}
	var result interface{}
	if job.Direction == "push" {
		result, err = syncengine.RunPush(c.Path, client, job.RemoteDatastore, progress)
	} else {
		result, err = syncengine.RunSync(c.Path, client, job.RemoteDatastore, progress)
	}
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	// TOFU enrollment: record the remote's fingerprint on first successful sync.
	if remote.Fingerprint == "" && client.Fingerprint != "" {
		updated := *remote
		updated.Fingerprint = client.Fingerprint
		if _, uerr := h.cfgMgr.Remotes.Update(remote.Name, updated); uerr != nil {
			log.Printf("[sync] failed to record fingerprint for remote %s: %v", remote.Name, uerr)
		}
	}
	writeOK(w, result)
}

func (h *Handler) handleVerifyJobs(w http.ResponseWriter, r *http.Request, dsName, jobName string) {
	c := h.mgr.Get(dsName)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	jm, err := ds.NewJobManager(dsName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeOK(w, jm.VerifyJobs.List())
	case http.MethodPost:
		var job ds.VerifyJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		created, err := jm.VerifyJobs.Create(job)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, created)
	case http.MethodDelete:
		if jobName == "" {
			writeErr(w, http.StatusBadRequest, "job name required")
			return
		}
		if err := jm.VerifyJobs.Delete(jobName); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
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

func (h *Handler) handleGC(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	t := tasks.Default.Start(name, "gc", time.Now())
	result, err := bkp.RunGCWithProgress(c.Path, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, result)
}

// handleCloudPush pushes the datastore to a configured S3/B2 cloud target with
// Object-Lock immutability, tracked as a "cloud-push" task.
func (h *Handler) handleCloudPush(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	tgt := h.cfgMgr.S3Targets.Get(r.URL.Query().Get("target"))
	if tgt == nil {
		writeErr(w, http.StatusBadRequest, "unknown cloud target — configure one in Configuration > Cloud Targets")
		return
	}
	if tgt.SecretKey == "" {
		writeErr(w, http.StatusBadRequest, "cloud target '"+tgt.Name+"' has no secret key configured")
		return
	}
	ct := cloud.Target{
		Endpoint: tgt.Endpoint, Bucket: tgt.Bucket, Region: tgt.Region,
		AccessKeyID: tgt.AccessKeyID, SecretKey: tgt.SecretKey, Prefix: tgt.Prefix,
		UseSSL: tgt.UseSSL, ObjectLockDays: tgt.ObjectLockDays,
	}
	t := tasks.Default.Start(name, "cloud-push", time.Now())
	result, err := cloud.PushDatastore(r.Context(), c.Path, ct, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeOK(w, result)
}

// handleTasks returns the live progress of GC/verify operations for a
// datastore, so the UI can show a progress bar + ETA while a sync request runs.
func (h *Handler) handleTasks(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeOK(w, tasks.Default.List(name))
}

func (h *Handler) handleVerify(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	t := tasks.Default.Start(name, "verify", time.Now())
	result, err := bkp.RunVerifyWithRepair(c.Path, h.repairSourceFor(name), func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, result)
}

// repairSourceFor builds a self-healing repair source from the datastore's first
// sync job remote (a copy to re-fetch corrupt/missing chunks from), or nil if
// none is configured.
func (h *Handler) repairSourceFor(name string) bkp.RepairSource {
	jm, err := ds.NewJobManager(name)
	if err != nil {
		return nil
	}
	for _, sj := range jm.SyncJobs.List() {
		rem := h.cfgMgr.Remotes.Get(sj.Remote)
		if rem != nil && rem.Token != "" {
			client := syncengine.NewClient(rem.Host, rem.Port, rem.Token, rem.Fingerprint, 0)
			return client.RepairSource(sj.RemoteDatastore)
		}
	}
	return nil
}

func (h *Handler) handlePrune(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.mgr.Get(name)
	if c == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return
	}
	var req struct {
		BackupType  string `json:"backup_type"`
		BackupID    string `json:"backup_id"`
		KeepLast    int    `json:"keep_last"`
		KeepHourly  int    `json:"keep_hourly"`
		KeepDaily   int    `json:"keep_daily"`
		KeepWeekly  int    `json:"keep_weekly"`
		KeepMonthly int    `json:"keep_monthly"`
		KeepYearly  int    `json:"keep_yearly"`
		DryRun      bool   `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.BackupType == "" || req.BackupID == "" {
		writeErr(w, http.StatusBadRequest, "backup_type and backup_id are required")
		return
	}
	policy := bkp.RetentionPolicy{
		KeepLast:    req.KeepLast,
		KeepHourly:  req.KeepHourly,
		KeepDaily:   req.KeepDaily,
		KeepWeekly:  req.KeepWeekly,
		KeepMonthly: req.KeepMonthly,
		KeepYearly:  req.KeepYearly,
	}
	result, err := bkp.RunPrune(c.Path, req.BackupType, req.BackupID, policy, req.DryRun)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, result)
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
