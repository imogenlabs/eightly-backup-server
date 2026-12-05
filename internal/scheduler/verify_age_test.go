package scheduler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

// verifyStore is a store with one backup in it.
func verifyStore(t *testing.T, name string) ds.Config {
	t.Helper()
	store := newStore(t)
	store.Name = name // the task registry is shared by every test
	chunk := []byte("a chunk worth keeping")
	sum := sha256.Sum256(chunk)
	if _, err := bkp.NewChunkStore(store.Path).PutChunk(hex.EncodeToString(sum[:]), chunk); err != nil {
		t.Fatal(err)
	}
	var idx bytes.Buffer
	if err := bkp.WriteFixedIndex(&idx, 1024, 1024, [][32]byte{sum}); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(store.Path, "vm", "100", "2026-05-01T12:00:00Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "disk0.fidx"), idx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	fsum := sha256.Sum256(idx.Bytes())
	m := &chunkfmt.Manifest{
		BackupType: "vm", BackupID: "100",
		BackupTime: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
		Files:      []chunkfmt.ManifestFile{{Filename: "disk0.fidx", Size: int64(idx.Len()), CSum: hex.EncodeToString(fsum[:])}},
	}
	if err := chunkfmt.WriteManifest(snap, m); err != nil {
		t.Fatal(err)
	}
	return store
}

func verifyLine(store ds.Config) string {
	for _, tk := range tasks.Default.List(store.Name) {
		if tk.Type == "verify" {
			return tk.Stage
		}
	}
	return ""
}

// Each verify job runs with its own re-verify age.
func TestScheduledVerifyUsesTheJobsOwnAge(t *testing.T) {
	s := New(nil, nil, nil)
	store := verifyStore(t, t.Name())

	thirty := ds.VerifyJob{Name: "a", Schedule: "daily", OutdatedAfter: "30d"}
	zero := ds.VerifyJob{Name: "b", Schedule: "daily", OutdatedAfter: "0d"}

	s.runVerify(store, thirty)
	if got := verifyLine(store); got != "1 checked, 0 already verified" {
		t.Fatalf("first run: %q", got)
	}
	bkp.MarkChanged(store.Path)
	s.runVerify(store, thirty)
	if got := verifyLine(store); got != "0 checked, 1 already verified" {
		t.Fatalf("a job with 30d read what had passed: %q", got)
	}
	bkp.MarkChanged(store.Path)
	s.runVerify(store, zero)
	if got := verifyLine(store); got != "1 checked, 0 already verified" {
		t.Fatalf("a job with 0d skipped something: %q", got)
	}
}

// AC8: a job file holding an old age that does not parse still runs (as 30d)
// and still gets its next run time saved.
func TestVerifyJobWithAnOldBadAgeStillRunsAndSavesItsNextRun(t *testing.T) {
	restore := ds.SetJobBasePath(t.TempDir() + string(os.PathSeparator))
	t.Cleanup(restore)
	store := verifyStore(t, t.Name())
	old := `[{"name":"nightly","schedule":"daily","ignore_verified":true,"outdated_after":"banana","comment":"","next_run":""}]`
	if err := os.WriteFile(ds.VerifyJobStorePath(store.Name), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	dsMgr := ds.NewTestManagerWithPath(filepath.Join(t.TempDir(), "datastores.json"), store)
	s := New(dsMgr, nil, nil)
	now := time.Now()
	s.cleanupLast[cleanupKey(store)] = &now // not the cleanup's turn

	s.tick(now)
	deadline := time.Now().Add(30 * time.Second)
	for {
		jm, err := ds.NewJobManager(store.Name)
		if err != nil {
			t.Fatal(err)
		}
		if jobs := jm.VerifyJobs.List(); len(jobs) == 1 && jobs[0].NextRun != "" {
			if jobs[0].OutdatedAfter != "banana" {
				t.Fatalf("the saved value was rewritten to %q", jobs[0].OutdatedAfter)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the job never saved its next run")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := verifyLine(store); got != "1 checked, 0 already verified" {
		t.Fatalf("the job did not run: %q", got)
	}
	// It ran as 30d: the next run leaves the backup unread.
	bkp.MarkChanged(store.Path)
	jm, _ := ds.NewJobManager(store.Name)
	s.runVerify(store, jm.VerifyJobs.List()[0])
	if got := verifyLine(store); got != "0 checked, 1 already verified" {
		t.Fatalf("a bad age did not run as 30d: %q", got)
	}
}
