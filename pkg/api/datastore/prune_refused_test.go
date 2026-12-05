package datastore

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

func postPrune(t *testing.T, mux http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/datastores/main/prune", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// EOS-2704: the box used to be told "removed 0" and the run looked clean.
func TestPruneAnswersWithAnErrorWhenADeleteIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can delete anything")
	}
	store := t.TempDir()
	group := filepath.Join(store, "host", "app")
	for _, ts := range []string{"2026-05-01T10:00:00Z", "2026-05-02T10:00:00Z"} {
		os.MkdirAll(filepath.Join(group, ts), 0o755)
		os.WriteFile(filepath.Join(group, ts, "index.json"), []byte("{}"), 0o644)
	}
	os.Chmod(group, 0o555)
	t.Cleanup(func() { os.Chmod(group, 0o755) })
	_, mux := setupWithStore(t, "main", store)

	rec := postPrune(t, mux, `{"backup_type":"host","backup_id":"app","keep_last":1}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500: %s", rec.Code, rec.Body)
	}
	resp := decode(t, rec)
	if resp.Success || !strings.Contains(resp.Error, "2026-05-01T10:00:00Z") || !strings.Contains(resp.Error, "permission denied") {
		t.Errorf("error does not name the snapshot and the reason: %+v", resp)
	}
}

func TestPruneRemembersTheBoxsRetentionButNotADryRun(t *testing.T) {
	store := t.TempDir()
	os.MkdirAll(filepath.Join(store, "host", "app", "2026-05-01T10:00:00Z"), 0o755)
	_, mux := setupWithStore(t, "main", store)

	postPrune(t, mux, `{"backup_type":"host","backup_id":"app","keep_daily":3,"dry_run":true}`)
	if got, _ := bkp.LoadRetentions(store); len(got) != 0 {
		t.Fatalf("a dry run was remembered: %+v", got)
	}
	postPrune(t, mux, `{"backup_type":"host","backup_id":"app","keep_daily":3}`)
	if got, _ := bkp.LoadRetentions(store); got["host/app"].KeepDaily != 3 {
		t.Fatalf("retention not remembered: %+v", got)
	}
}

// A policy the server could not record must not be acknowledged: the box would
// believe it had switched pruning off while the scheduled pass kept applying
// the old one.
func TestPruneFailsWhenTheRetentionCannotBeRecorded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	store := t.TempDir()
	snap := filepath.Join(store, "host", "app", "2026-05-01T10:00:00Z")
	os.MkdirAll(snap, 0o755)
	os.Chmod(store, 0o555)
	t.Cleanup(func() { os.Chmod(store, 0o755) })
	_, mux := setupWithStore(t, "main", store)

	rec := postPrune(t, mux, `{"backup_type":"host","backup_id":"app","keep_last":1}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500: %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(snap); err != nil {
		t.Error("a prune ran under a policy that was not recorded")
	}
}

// A manual GC must wait for a sync that is writing chunks into the same store.
func TestManualGCWaitsForASyncOnTheSameStore(t *testing.T) {
	store := t.TempDir()
	if err := bkp.NewChunkStore(store).Init(); err != nil {
		t.Fatal(err)
	}
	_, mux := setupWithStore(t, "main", store)

	unlock := bkp.LockStore(store)
	done := make(chan struct{})
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/datastores/main/gc", nil)
		mux.ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("garbage collection ran while a sync held the store")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("garbage collection never ran after the store was released")
	}
}
