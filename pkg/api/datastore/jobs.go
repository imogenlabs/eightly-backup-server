package datastore

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/apierr"
)

func (h *Handler) handlePruneGC(w http.ResponseWriter, r *http.Request, dsName, jobName string) {
	c := h.authorizedGet(w, r, dsName)
	if c == nil {
		return
	}
	jm, err := ds.NewJobManager(dsName)
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "NewJobManager", err)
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
		// A prune policy changes what the next cleanup could remove.
		bkp.MarkChanged(c.Path)
		created, err := jm.PruneGC.Create(job)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create prune-gc job", err)
			return
		}
		writeOK(w, created)
	case http.MethodDelete:
		if jobName == "" {
			writeErr(w, http.StatusBadRequest, "job name required")
			return
		}
		bkp.MarkChanged(c.Path)
		if err := jm.PruneGC.Delete(jobName); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete prune-gc job", err)
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleSyncJobs(w http.ResponseWriter, r *http.Request, dsName, jobName string) {
	c := h.authorizedGet(w, r, dsName)
	if c == nil {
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
		serverErr(w, http.StatusInternalServerError, "NewJobManager", err)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create sync job", err)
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
			apierr.WriteError(w, r, http.StatusBadRequest, "could not update sync job", err)
			return
		}
		writeOK(w, updated)
	case http.MethodDelete:
		if jobName == "" {
			writeErr(w, http.StatusBadRequest, "job name required")
			return
		}
		if err := jm.SyncJobs.Delete(jobName); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete sync job", err)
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
		serverErr(w, http.StatusInternalServerError, "NewJobManager", err)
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
	switch job.Direction {
	case "cloud":
		h.runCloudPush(w, context.Background(), c, job.Target)
		return
	case "", "pull", "push":
	default:
		writeErr(w, http.StatusBadRequest, "sync job has unknown direction '"+job.Direction+"'")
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

	// Garbage collection must not run between this sync writing a chunk and
	// publishing the snapshot that references it.
	defer bkp.LockStore(c.Path)()
	client := syncengine.NewClient(remote.Host, remote.Port, remote.Token, remote.Fingerprint, syncengine.ParseRate(job.BandwidthLimit), remote.AllowPrivate)
	t := tasks.Default.Start(c.Name, "sync", time.Now())
	progress := func(cur, total int, stage string) {
		tasks.Default.Progress(t, cur, total, stage, time.Now())
	}
	var result *syncengine.SyncResult
	if job.Direction == "push" {
		result, err = h.pushToRemote(c.Path, client, job.RemoteDatastore, progress)
	} else {
		result, err = h.pullFromRemote(c.Path, client, job.RemoteDatastore, progress)
	}
	engineRan := err == nil
	var failed error
	if engineRan {
		failed = syncengine.FailedSnapshots(result.Errors)
		err = failed
	}
	tasks.Default.Finish(t, err, time.Now())
	if !engineRan {
		serverErr(w, http.StatusBadGateway, "runSyncJob", err)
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
	if failed != nil {
		log.Printf("[sync] %s/%s: %v", c.Name, jobName, failed)
		writeErr(w, http.StatusBadGateway, failed.Error())
		return
	}
	writeOK(w, result)
}

// verifyJobView is a verify job as the list shows it: the saved job plus the
// re-verify age it actually runs with.
type verifyJobView struct {
	ds.VerifyJob
	EffectiveOutdatedAfter  string `json:"effective_outdated_after"`
	OutdatedAfterUnderstood bool   `json:"outdated_after_understood"`
}

func (h *Handler) handleVerifyJobs(w http.ResponseWriter, r *http.Request, dsName, jobName string) {
	if c := h.authorizedGet(w, r, dsName); c == nil {
		return
	}
	jm, err := ds.NewJobManager(dsName)
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "NewJobManager", err)
		return
	}

	switch r.Method {
	case http.MethodGet:
		jobs := jm.VerifyJobs.List()
		out := make([]verifyJobView, len(jobs))
		for i, j := range jobs {
			_, label, ok := j.ReverifyAge()
			out[i] = verifyJobView{VerifyJob: j, EffectiveOutdatedAfter: label, OutdatedAfterUnderstood: ok}
		}
		writeOK(w, out)
	case http.MethodPost:
		var job ds.VerifyJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		// Checked here, not in the job store, so the scheduler can still save a
		// job's next run time when an old file holds a value that does not parse.
		if job.OutdatedAfter != "" {
			if _, err := ds.ParseOutdatedAfter(job.OutdatedAfter); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		created, err := jm.VerifyJobs.Create(job)
		if err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not create verify job", err)
			return
		}
		writeOK(w, created)
	case http.MethodDelete:
		if jobName == "" {
			writeErr(w, http.StatusBadRequest, "job name required")
			return
		}
		if err := jm.VerifyJobs.Delete(jobName); err != nil {
			apierr.WriteError(w, r, http.StatusBadRequest, "could not delete verify job", err)
			return
		}
		writeOK(w, nil)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
