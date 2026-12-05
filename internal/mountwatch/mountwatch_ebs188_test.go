package mountwatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

const thirtyDays = 30 * 24 * time.Hour

// diskWithABackup is a datastore holding one backup, and that backup's chunk
// digest.
func diskWithABackup(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	cs := bkp.NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	chunk := []byte("a chunk on a rotation disk")
	sum := sha256.Sum256(chunk)
	digest := hex.EncodeToString(sum[:])
	if _, err := cs.PutChunk(digest, chunk); err != nil {
		t.Fatal(err)
	}
	var idx bytes.Buffer
	if err := bkp.WriteFixedIndex(&idx, 1024, 1024, [][32]byte{sum}); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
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
	return dir, digest
}

func recordCount(t *testing.T, dir string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ".ebs-verified.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fd struct {
		Records map[string]json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(b, &fd); err != nil {
		t.Fatal(err)
	}
	return len(fd.Records)
}

// A disk that was unplugged may come back damaged or swapped: nothing said
// about it before is kept, so the next run cannot be skipped whole.
func TestEBS188_AnUnpluggedDiskLosesWhatWasVerified(t *testing.T) {
	dir, _ := diskWithABackup(t)
	if _, err := bkp.RunVerifyWithSessions(dir, nil, nil, bkp.VerifyOptions{ReverifyAfter: thirtyDays}, nil); err != nil {
		t.Fatal(err)
	}
	w := newTestWatcher([]ds.Config{{Name: "usb", Path: dir, Removable: true}})
	w.isMounted = func(string) bool { return true }
	w.scan(time.Now()) // boot prime
	w.isMounted = func(string) bool { return false }
	w.scan(time.Now())

	away := dir + ".away"
	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Rename(away, dir) })
	if _, err := bkp.RunVerifyWithSessions(dir, nil, nil, bkp.VerifyOptions{ReverifyAfter: thirtyDays}, nil); err == nil {
		t.Fatal("a run after the disk was unplugged was skipped without looking at it")
	}
}

// A disk that comes back is read in full, whatever was recorded before.
func TestEBS188_AReturningDiskIsVerifiedInFull(t *testing.T) {
	restore := ds.SetJobBasePath(t.TempDir() + string(os.PathSeparator))
	t.Cleanup(restore)
	dir, digest := diskWithABackup(t)
	if _, err := bkp.RunVerifyWithSessions(dir, nil, nil, bkp.VerifyOptions{ReverifyAfter: thirtyDays}, nil); err != nil {
		t.Fatal(err)
	}
	if recordCount(t, dir) != 1 {
		t.Fatal("setup: the backup was not recorded as verified")
	}
	// Damage the chunk behind the server's back, as a disk away from it can be.
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == digest {
			os.WriteFile(p, []byte("rot"), 0o644)
		}
		return nil
	})
	jm, err := ds.NewJobManager("usb")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jm.VerifyJobs.Create(ds.VerifyJob{Name: "nightly", Schedule: "daily"}); err != nil {
		t.Fatal(err)
	}

	newTestWatcher(nil).defaultRunJobs(ds.Config{Name: "usb", Path: dir, Removable: true})
	if n := recordCount(t, dir); n != 0 {
		t.Fatalf("%d record(s) left: the returning disk was not read in full", n)
	}
}

// A scheduled verify may get to a returned disk before this watcher's own
// jobs do. It must read everything too.
func TestEBS188_AScheduledVerifyOnAReturnedDiskReadsEverything(t *testing.T) {
	dir, digest := diskWithABackup(t)
	opts := bkp.VerifyOptions{ReverifyAfter: thirtyDays}
	if _, err := bkp.RunVerifyWithSessions(dir, nil, nil, opts, nil); err != nil {
		t.Fatal(err)
	}
	w := newTestWatcher([]ds.Config{{Name: "usb", Path: dir, Removable: true}})
	w.runJobs = func(ds.Config) {} // the watcher's own jobs have not run yet
	w.isMounted = func(string) bool { return true }
	w.scan(time.Now()) // boot prime
	w.isMounted = func(string) bool { return false }
	w.scan(time.Now())
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == digest {
			os.WriteFile(p, []byte("rot"), 0o644)
		}
		return nil
	})
	w.isMounted = func(string) bool { return true }
	w.scan(time.Now())

	res, err := bkp.RunVerifyWithSessions(dir, nil, nil, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsAlreadyVerified != 0 || res.ChunksCorrupt == 0 {
		t.Fatalf("already=%d corrupt=%d: a scheduled verify trusted records from before the disk left", res.SnapshotsAlreadyVerified, res.ChunksCorrupt)
	}
}
