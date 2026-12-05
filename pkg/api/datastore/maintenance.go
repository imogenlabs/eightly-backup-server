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
	var paused *bkp.CollectionPaused
	if errors.As(err, &paused) {
		tasks.Default.Paused(t, "nothing deleted: "+paused.Reasons[0].Text, time.Now())
		writePaused(w, c.Path, err)
		return
	}
	tasks.Default.Finish(t, err, time.Now())
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "RunGC", err)
		return
	}
	writeOK(w, result)
}

// writePaused answers 409 when err says cleanup is paused because backups have
// gone that the server did not remove (EBS-220), and reports whether it did.
// The body carries the pause as the datastore page shows it.
func writePaused(w http.ResponseWriter, datastorePath string, err error) bool {
	var paused *bkp.CollectionPaused
	if !errors.As(err, &paused) {
		return false
	}
	data := map[string]interface{}{"paused": true, "key": paused.Key(), "reasons": paused.Texts(5000)}
	if st, lerr := bkp.LoadState(datastorePath); lerr == nil && st.GCPaused != nil {
		data["since"] = st.GCPaused.Since
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	msg := "Cleanup is paused and nothing was deleted."
	if len(paused.Reasons) > 0 {
		msg = "Cleanup is paused and nothing was deleted: " + paused.Reasons[0].Text
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": msg, "data": data})
	return true
}

// handleGCAccept is the owner saying "they are gone, carry on" to the pause
// the page showed. It deletes nothing; the next cleanup does.
func (h *Handler) handleGCAccept(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Key == "" {
		writeErr(w, http.StatusBadRequest, "key is required: it names the pause being accepted")
		return
	}
	defer bkp.LockStore(c.Path)()
	err := bkp.AcceptVanished(c.Path, req.Key, h.active)
	switch {
	case err == nil:
		log.Printf("[datastore] %s: the owner accepted that the missing backups are gone (pause %s)", name, req.Key)
		writeOK(w, map[string]interface{}{"accepted": true})
	case errors.Is(err, bkp.ErrPauseChanged):
		writeErr(w, http.StatusConflict, "What is missing has changed since this page was loaded. Look at the list again before choosing.")
	case errors.Is(err, bkp.ErrCannotAccept):
		writeErr(w, http.StatusConflict, "A backup folder cannot be read right now, so nothing is known to be gone. Cleanup stays paused until it can be read.")
	default:
		serverErr(w, http.StatusInternalServerError, "AcceptVanished", err)
	}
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
	ct, msg := h.cloudTarget(target)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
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
	if errors.Is(err, cloud.ErrPrefixOwned) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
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
	result, err := bkp.RunVerifyWithSessions(c.Path, h.repairSourceFor(name), h.active, bkp.VerifyOptions{Full: true}, func(cur, total int, stage string) {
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
	// Under the store lock, so a verify never reads a backup this deletes.
	defer bkp.LockStore(c.Path)()
	policy := bkp.RetentionPolicy{
		KeepLast:    req.KeepLast,
		KeepHourly:  req.KeepHourly,
		KeepDaily:   req.KeepDaily,
		KeepWeekly:  req.KeepWeekly,
		KeepMonthly: req.KeepMonthly,
		KeepYearly:  req.KeepYearly,
	}
	if !req.DryRun {
		// A paused cleanup refuses the whole request: the retention is not
		// taken either, so the box is not told "refused" about a policy the
		// scheduled pass would then apply anyway (EBS-220).
		if writePaused(w, c.Path, bkp.CheckBeforeCleanup(c.Path, h.active)) {
			return
		}
		// The box's own retention is what the server applies on its schedule.
		if err := bkp.RememberRetention(c.Path, req.BackupType, req.BackupID, policy); err != nil {
			// Not acknowledged: the box would think it changed a policy the
			// scheduled pass is still applying in its old form.
			serverErr(w, http.StatusInternalServerError, "RememberRetention", err)
			return
		}
	}
	// The check was made above, once, before the retention was saved: the
	// prune itself does not make it again, so it cannot refuse after the save.
	result, err := bkp.RunPruneAfterCheck(c.Path, req.BackupType, req.BackupID, policy, req.DryRun, h.active)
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
