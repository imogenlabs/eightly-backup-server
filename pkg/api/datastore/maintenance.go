package datastore

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

func (h *Handler) handleGC(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	defer bkp.LockStore(c.Path)()
	t := tasks.Default.Start(name, "gc", time.Now())
	result, err := bkp.RunGCSafe(c.Path, h.active, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "RunGC", err)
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
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	h.runCloudPush(w, r.Context(), *c, r.URL.Query().Get("target"))
}

// runCloudPush pushes the datastore to the named cloud target as a "cloud-push"
// task, under the store lock so GC cannot run between a chunk upload and the
// snapshot that needs it. The cloud-push endpoint and a cloud sync job's
// "Run now" both come through here.
func (h *Handler) runCloudPush(w http.ResponseWriter, ctx context.Context, c ds.Config, target string) {
	tgt := h.cfgMgr.S3Targets.Get(target)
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
		UseSSL: tgt.UseSSL, ObjectLockDays: tgt.ObjectLockDays, AllowPrivate: tgt.AllowPrivate,
	}
	defer bkp.LockStore(c.Path)()
	t := tasks.Default.Start(c.Name, "cloud-push", time.Now())
	result, err := h.pushToCloud(ctx, c.Path, ct, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	var failed error
	if err == nil {
		failed = syncengine.FailedSnapshots(result.Errors)
	}
	tasks.Default.Finish(t, firstErr(err, failed), time.Now())
	if err != nil {
		serverErr(w, http.StatusBadGateway, "PushDatastore", err)
		return
	}
	if failed != nil {
		log.Printf("[cloud-push] %s: %v", c.Name, failed)
		writeErr(w, http.StatusBadGateway, failed.Error())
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
	if c := h.authorizedGet(w, r, name); c == nil {
		return
	}
	writeOK(w, tasks.Default.List(name))
}

func (h *Handler) handleVerify(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	t := tasks.Default.Start(name, "verify", time.Now())
	result, err := bkp.RunVerifyWithRepair(c.Path, h.repairSourceFor(name), func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "RunVerify", err)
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
			client := syncengine.NewClient(rem.Host, rem.Port, rem.Token, rem.Fingerprint, 0, rem.AllowPrivate)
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
	c := h.authorizedGet(w, r, name)
	if c == nil {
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
	if !req.DryRun {
		// The box's own retention is what the server applies on its schedule.
		if err := bkp.RememberRetention(c.Path, req.BackupType, req.BackupID, policy); err != nil {
			// Not acknowledged: the box would think it changed a policy the
			// scheduled pass is still applying in its old form.
			serverErr(w, http.StatusInternalServerError, "RememberRetention", err)
			return
		}
	}
	result, err := bkp.RunPruneSafe(c.Path, req.BackupType, req.BackupID, policy, req.DryRun, h.active)
	var failed *bkp.PruneFailedError
	if errors.As(err, &failed) {
		log.Printf("[datastore] RunPrune: %v", err)
		writeErr(w, http.StatusInternalServerError, failed.Error())
		return
	}
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "RunPrune", err)
		return
	}
	writeOK(w, result)
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
