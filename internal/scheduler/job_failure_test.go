package scheduler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/syncengine"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

const lostSnapshot = "vm/100 @ 2026-06-05T12:00:00Z: simulated failure"

// newJobFixture returns a scheduler with a remote, a cloud target and a webhook
// notification target, plus the alert bodies the webhook has received.
func newJobFixture(t *testing.T, name string) (*Scheduler, ds.Config, func() []string) {
	t.Helper()
	var (
		mu     sync.Mutex
		alerts []string
	)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		alerts = append(alerts, string(b))
		mu.Unlock()
	}))
	t.Cleanup(hook.Close)

	mgr := cfg.NewTestManager(t.TempDir())
	must := func(_ interface{}, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(mgr.Remotes.Create(cfg.Remote{Name: "offsite", Host: "127.0.0.1", Port: 8007, Token: "tok", AllowPrivate: true}))
	must(mgr.S3Targets.Create(cfg.S3Target{Name: "bucket", Endpoint: "127.0.0.1:9000", Bucket: "b", AccessKeyID: "k", SecretKey: "s", AllowPrivate: true}))
	must(mgr.Notifications.Create(cfg.Notification{Name: "hook", Type: "webhook", Endpoint: hook.URL, Enabled: true, AllowPrivate: true}))

	s := New(nil, mgr, nil)
	store := ds.TestConfig(name, t.TempDir())
	return s, store, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), alerts...)
	}
}

func taskFor(t *testing.T, store, typ string) tasks.Task {
	t.Helper()
	for _, tk := range tasks.Default.List(store) {
		if tk.Type == typ {
			return tk
		}
	}
	t.Fatalf("no %s task recorded for %s", typ, store)
	return tasks.Task{}
}

func wantFailed(t *testing.T, tk tasks.Task, alerts []string) {
	t.Helper()
	if tk.Status != tasks.StatusFailed {
		t.Errorf("task status = %q, want failed", tk.Status)
	}
	if !strings.Contains(tk.Error, lostSnapshot) {
		t.Errorf("task error does not name the snapshot: %q", tk.Error)
	}
	if len(alerts) != 1 || !strings.Contains(alerts[0], lostSnapshot) {
		t.Errorf("want one alert naming the snapshot, got %v", alerts)
	}
}

func TestPushJobWithAFailedSnapshotEndsFailedAndAlerts(t *testing.T) {
	s, store, alerts := newJobFixture(t, "job-fail-push")
	s.pushToRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		return &syncengine.SyncResult{SnapshotsPushed: 1, Errors: []string{lostSnapshot}}, nil
	}
	s.runSync(store, ds.SyncJob{Name: "j", Remote: "offsite", RemoteDatastore: "x", Direction: "push"})
	wantFailed(t, taskFor(t, store.Name, "sync"), alerts())
}

func TestPullJobWithAFailedSnapshotEndsFailedAndAlerts(t *testing.T) {
	s, store, alerts := newJobFixture(t, "job-fail-pull")
	s.pullFromRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		return &syncengine.SyncResult{SnapshotsPulled: 1, Errors: []string{lostSnapshot}}, nil
	}
	s.runSync(store, ds.SyncJob{Name: "j", Remote: "offsite", RemoteDatastore: "x", Direction: "pull"})
	wantFailed(t, taskFor(t, store.Name, "sync"), alerts())
}

func TestCloudJobWithAFailedSnapshotEndsFailedAndAlerts(t *testing.T) {
	s, store, alerts := newJobFixture(t, "job-fail-cloud")
	s.pushToCloud = func(context.Context, string, cloud.Target, func(int, int, string)) (*cloud.PushResult, error) {
		return &cloud.PushResult{SnapshotsPushed: 1, Errors: []string{lostSnapshot}}, nil
	}
	s.runSync(store, ds.SyncJob{Name: "j", Direction: "cloud", Target: "bucket"})
	wantFailed(t, taskFor(t, store.Name, "cloud-push"), alerts())
}

func TestCleanSyncJobStaysDoneAndSilent(t *testing.T) {
	s, store, alerts := newJobFixture(t, "job-clean-push")
	s.pushToRemote = func(string, *syncengine.Client, string, func(int, int, string)) (*syncengine.SyncResult, error) {
		return &syncengine.SyncResult{SnapshotsPushed: 2}, nil
	}
	s.runSync(store, ds.SyncJob{Name: "j", Remote: "offsite", RemoteDatastore: "x", Direction: "push"})
	if tk := taskFor(t, store.Name, "sync"); tk.Status != tasks.StatusDone {
		t.Errorf("clean run status = %q, want done", tk.Status)
	}
	if a := alerts(); len(a) != 0 {
		t.Errorf("clean run alerted: %v", a)
	}
}
