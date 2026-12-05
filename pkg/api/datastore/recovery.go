package datastore

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

// Saving a datastore's key and bringing a cloud copy back with it (EBS-212).
// Both routes are POST under /api/datastores/, which the policy limits to
// admins.

// handleRecoveryKey hands an admin the datastore's key as a small text file to
// keep away from the server. Without it, the cloud copy cannot be restored.
func (h *Handler) handleRecoveryKey(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	mk, err := chunkfmt.LoadMasterKey(c.Path)
	if os.IsNotExist(err) {
		writeErr(w, http.StatusNotFound, "this datastore has no key yet: it gets one with its first backup")
		return
	}
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "LoadMasterKey", err)
		return
	}
	uid, _ := caller(r)
	log.Printf("[SECURITY] datastore.recovery_key_exported user=%s datastore=%q", uid, c.Name)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+c.Name+`-recovery-key.txt"`)
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, chunkfmt.FormatRecoveryKey(c.Name, mk))
}

// handleCloudImport brings every backup in a cloud target into this datastore,
// using the recovery key the owner saved.
func (h *Handler) handleCloudImport(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	var req struct {
		RecoveryKey string `json:"recovery_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "send the recovery key as {\"recovery_key\": \"...\"}")
		return
	}
	mk, err := chunkfmt.ParseRecoveryKey(req.RecoveryKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ct, msg := h.cloudTarget(r.URL.Query().Get("target"))
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}

	defer bkp.LockStore(c.Path)()
	t := tasks.Default.Start(c.Name, "cloud-import", time.Now())
	result, err := h.importFromCloud(r.Context(), c.Path, ct, mk, func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	})
	var failed error
	if err == nil {
		failed = syncengine.FailedSnapshots(result.Errors)
	}
	tasks.Default.Finish(t, firstErr(err, failed), time.Now())
	uid, _ := caller(r)
	switch {
	case errors.Is(err, cloud.ErrWrongKey), errors.Is(err, cloud.ErrUnsigned):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, chunkfmt.ErrKeyMismatch):
		writeErr(w, http.StatusConflict, "this datastore already holds backups made with a different key: restore into a new, empty datastore")
		return
	case err != nil:
		serverErr(w, http.StatusBadGateway, "ImportDatastore", err)
		return
	}
	log.Printf("[SECURITY] datastore.cloud_import user=%s datastore=%q target=%q imported=%d errors=%d",
		uid, c.Name, ct.Bucket, result.SnapshotsImported, len(result.Errors))
	if failed != nil {
		writeErr(w, http.StatusBadGateway, failed.Error())
		return
	}
	writeOK(w, result)
}

// cloudTarget resolves a configured cloud target by name, or says what is
// wrong with it.
func (h *Handler) cloudTarget(name string) (cloud.Target, string) {
	tgt := h.cfgMgr.S3Targets.Get(name)
	if tgt == nil {
		return cloud.Target{}, "unknown cloud target — configure one in Configuration > Cloud Targets"
	}
	if tgt.SecretKey == "" {
		return cloud.Target{}, "cloud target '" + tgt.Name + "' has no secret key configured"
	}
	return cloud.Target{
		Endpoint: tgt.Endpoint, Bucket: tgt.Bucket, Region: tgt.Region,
		AccessKeyID: tgt.AccessKeyID, SecretKey: tgt.SecretKey, Prefix: tgt.Prefix,
		UseSSL: tgt.UseSSL, ObjectLockDays: tgt.ObjectLockDays, AllowPrivate: tgt.AllowPrivate,
	}, ""
}
