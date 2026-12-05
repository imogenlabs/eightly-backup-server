package datastore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

const lostSnapshot = "vm/100 @ 2026-06-05T12:00:00Z: simulated failure"

func runNowFixture(t *testing.T, name string) (*Handler, http.Handler) {
	t.Helper()
	t.Cleanup(ds.SetJobBasePath(t.TempDir() + "/"))
	mgr := cfg.NewTestManager(t.TempDir())
	if _, err := mgr.Remotes.Create(cfg.Remote{Name: "offsite", Host: "127.0.0.1", Port: 8007, Token: "tok", AllowPrivate: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.S3Targets.Create(cfg.S3Target{Name: "bucket", Endpoint: "127.0.0.1:9000", Bucket: "b", AccessKeyID: "k", SecretKey: "s", AllowPrivate: true}); err != nil {
		t.Fatal(err)
	}
	dsMgr := ds.NewTestManagerWithPath(filepath.Join(t.TempDir(), "datastores.json"), ds.TestConfig(name, t.TempDir()))
	h := NewHandler(dsMgr, mgr, nil)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return h, adminCtx(mux)
}

func lastTask(t *testing.T, store, typ string) tasks.Task {
	t.Helper()
	for _, tk := range tasks.Default.List(store) {
		if tk.Type == typ {
			return tk
		}
	}
	t.Fatalf("no %s task for %s", typ, store)
	return tasks.Task{}
}

func checkFailedRun(t *testing.T, rec *httptest.ResponseRecorder, tk tasks.Task) {
	t.Helper()
	if tk.Status != tasks.StatusFailed || !strings.Contains(tk.Error, lostSnapshot) {
		t.Errorf("task = %q / %q, want failed naming the snapshot", tk.Status, tk.Error)
	}
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), lostSnapshot) {
		t.Errorf("response = %d %s, want 502 naming the snapshot", rec.Code, rec.Body.String())
	}
}

func runSyncNow(t *testing.T, name, direction string, h *Handler, mux http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	return runJobNow(t, name, ds.SyncJob{Name: "j", Remote: "offsite", RemoteDatastore: "x", Direction: direction, Schedule: "daily"}, mux)
}

func runJobNow(t *testing.T, name string, job ds.SyncJob, mux http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	jm, err := ds.NewJobManager(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jm.SyncJobs.Create(job); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/datastores/"+name+"/sync-jobs/j/run", nil))
	return rec
}

func TestRunNowPushWithAFailedSnapshotEndsFailed(t *testing.T) {
	h, mux := runNowFixture(t, "runnow-push")
	h.pushToRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		return &syncengine.SyncResult{SnapshotsPushed: 1, Errors: []string{lostSnapshot}}, nil
	}
	rec := runSyncNow(t, "runnow-push", "push", h, mux)
	checkFailedRun(t, rec, lastTask(t, "runnow-push", "sync"))
}

func TestRunNowPullWithAFailedSnapshotEndsFailed(t *testing.T) {
	h, mux := runNowFixture(t, "runnow-pull")
	h.pullFromRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		return &syncengine.SyncResult{SnapshotsPulled: 1, Errors: []string{lostSnapshot}}, nil
	}
	rec := runSyncNow(t, "runnow-pull", "pull", h, mux)
	checkFailedRun(t, rec, lastTask(t, "runnow-pull", "sync"))
}

func TestRunNowCloudPushWithAFailedSnapshotEndsFailed(t *testing.T) {
	h, mux := runNowFixture(t, "runnow-cloud")
	h.pushToCloud = func(context.Context, string, cloud.Target, func(int, int, string)) (*cloud.PushResult, error) {
		return &cloud.PushResult{SnapshotsPushed: 1, Errors: []string{lostSnapshot}}, nil
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/datastores/runnow-cloud/cloud-push?target=bucket", nil))
	checkFailedRun(t, rec, lastTask(t, "runnow-cloud", "cloud-push"))
}

func TestRunNowCleanPushStaysDone(t *testing.T) {
	h, mux := runNowFixture(t, "runnow-clean")
	h.pushToRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		return &syncengine.SyncResult{SnapshotsPushed: 2}, nil
	}
	rec := runSyncNow(t, "runnow-clean", "push", h, mux)
	if rec.Code != http.StatusOK || lastTask(t, "runnow-clean", "sync").Status != tasks.StatusDone {
		t.Errorf("clean run: %d, task %q", rec.Code, lastTask(t, "runnow-clean", "sync").Status)
	}
}

// A job made with "Cloud" has no remote; Run now must push to its target
// instead of looking the missing remote up.
func TestRunNowCloudJobPushesToItsTarget(t *testing.T) {
	h, mux := runNowFixture(t, "runnow-cloudjob")
	var gotBucket string
	h.pushToCloud = func(_ context.Context, _ string, ct cloud.Target, _ func(int, int, string)) (*cloud.PushResult, error) {
		gotBucket = ct.Bucket
		return &cloud.PushResult{SnapshotsPushed: 1}, nil
	}
	h.pushToRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		t.Error("a cloud job must not run a remote push")
		return nil, nil
	}
	h.pullFromRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		t.Error("a cloud job must not pull")
		return nil, nil
	}
	rec := runJobNow(t, "runnow-cloudjob", ds.SyncJob{Name: "j", Direction: "cloud", Target: "bucket", Schedule: "daily"}, mux)
	if rec.Code != http.StatusOK || gotBucket != "b" {
		t.Fatalf("run now: %d %s, bucket %q", rec.Code, rec.Body.String(), gotBucket)
	}
	if tk := lastTask(t, "runnow-cloudjob", "cloud-push"); tk.Status != tasks.StatusDone {
		t.Errorf("task = %q, want done", tk.Status)
	}
}

func TestRunNowCloudJobWithAFailedSnapshotEndsFailed(t *testing.T) {
	h, mux := runNowFixture(t, "runnow-cloudjob-fail")
	h.pushToCloud = func(context.Context, string, cloud.Target, func(int, int, string)) (*cloud.PushResult, error) {
		return &cloud.PushResult{Errors: []string{lostSnapshot}}, nil
	}
	rec := runJobNow(t, "runnow-cloudjob-fail", ds.SyncJob{Name: "j", Direction: "cloud", Target: "bucket", Schedule: "daily"}, mux)
	checkFailedRun(t, rec, lastTask(t, "runnow-cloudjob-fail", "cloud-push"))
}

func TestRunNowCloudJobNeedsAConfiguredTarget(t *testing.T) {
	_, mux := runNowFixture(t, "runnow-cloudjob-none")
	for _, target := range []string{"", "nope"} {
		rec := runJobNow(t, "runnow-cloudjob-none", ds.SyncJob{Name: "j" + target, Direction: "cloud", Target: target, Schedule: "daily"}, mux)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("target %q: got %d, want 400", target, rec.Code)
		}
	}
}

func TestRunNowUnknownDirectionIsRefused(t *testing.T) {
	_, mux := runNowFixture(t, "runnow-weird")
	rec := runSyncNow(t, "runnow-weird", "sideways", nil, mux)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "sideways") {
		t.Errorf("got %d %s, want 400 naming the direction", rec.Code, rec.Body.String())
	}
}
