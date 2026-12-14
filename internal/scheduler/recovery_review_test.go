package scheduler

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// From the release review: a backup removed by cleanup while it was being
// checked is gone, not damaged. No failure is recorded and no alert is sent.
func TestRecoveryCheckBackupRemovedMidCheckIsNotAFailure(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	snapDir, digests := addSignedBackup(t, store.Path, "web01", "2026-05-03T12:00:00Z", map[string][]byte{
		"data/a.txt": []byte("contents a"),
	})
	// Cleanup removed the backup and then its pieces while the check ran.
	for _, dig := range digests {
		if err := os.Remove(filepath.Join(store.Path, ".chunks", dig[:4], dig)); err != nil {
			t.Fatal(err)
		}
	}
	saved := afterRecoveryTargetChecked
	t.Cleanup(func() { afterRecoveryTargetChecked = saved })
	afterRecoveryTargetChecked = func(dir string) {
		if dir == snapDir {
			_ = os.RemoveAll(snapDir)
		}
	}

	s.runRecoveryCheck(store)

	if got := alerts(); len(got) != 0 {
		t.Fatalf("a backup removed mid-check raised %d alert(s): %v", len(got), got)
	}
	if checks, _ := bkp.ListChecks(store.Path, "host", "web01"); len(checks) != 0 {
		t.Fatalf("recorded %d check(s) for a removed backup: %+v", len(checks), checks)
	}
}

// Only one test restore runs at a time on the server, so after an update the
// datastores do not all start reading at once.
func TestRecoveryChecksRunOneAtATime(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	addSignedBackup(t, store.Path, "laptop", "2026-05-02T10:00:00Z", map[string][]byte{"docs/a.txt": []byte("hello")})

	s.recoveryOne <- struct{}{} // another datastore's check is running
	if !s.RunRecoveryCheckNow(store) {
		t.Fatal("test restore now did not start")
	}
	time.Sleep(300 * time.Millisecond)
	if checks, _ := bkp.ListChecks(store.Path, "host", "laptop"); len(checks) != 0 {
		t.Fatal("a second test restore ran while another was running")
	}
	<-s.recoveryOne // the other check finished
	deadline := time.Now().Add(10 * time.Second)
	for {
		if checks, _ := bkp.ListChecks(store.Path, "host", "laptop"); len(checks) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the waiting test restore never ran")
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitRecoveryIdle(t, s, store.Name)
}

// waitRecoveryIdle waits until no test restore of the datastore is running, so
// the fixture is not removed while the worker still writes to it.
func waitRecoveryIdle(t *testing.T, s *Scheduler, name string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		busy := s.running[name+":recovery-check"]
		s.mu.Unlock()
		if !busy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the test restore did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Test restore now reports whether it started a run, even when two requests
// arrive at the same moment.
func TestRunRecoveryCheckNowStartsOnlyOnceUnderARace(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	s.recoveryOne <- struct{}{} // hold any run so both requests overlap
	defer func() {
		<-s.recoveryOne
		waitRecoveryIdle(t, s, store.Name)
	}()
	started := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func() { started <- s.RunRecoveryCheckNow(store) }()
	}
	a, b := <-started, <-started
	if a == b {
		t.Fatalf("two requests at once: started %v and %v, want exactly one", a, b)
	}
}

// From the second release review: a check whose result could not be saved does
// not count as the week's test restore; it is retried after the short gap.
func TestRecoveryCheckUnsavedResultIsRetriedSoon(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	addSignedBackup(t, store.Path, "laptop", "2026-05-02T10:00:00Z", map[string][]byte{"docs/a.txt": []byte("hello")})
	// The check history cannot be written: a folder stands where the file goes.
	if err := os.Mkdir(filepath.Join(store.Path, ".ebs-checks.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.runRecoveryCheck(store)
	if !s.recoveryCheckDueFor(store, now.Add(recoveryCheckEmptyRetry+time.Minute)) {
		t.Fatal("a check that could not be saved counted as the week's test restore")
	}
}

// From CodeRabbit's release review: a backup holding both files and a disk
// image is not a full pass when only the files were rebuilt; the disk image is
// counted as not checked, so the result is a sample.
func TestRecoveryCheckMixedBackupWithDiskImageIsASample(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	snapDir, _ := addSignedBackup(t, store.Path, "vmhost", "2026-05-02T10:00:00Z", map[string][]byte{"docs/a.txt": []byte("hello")})
	raw, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := chunkfmt.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	img := []byte("not a real fixed index")
	if err := os.WriteFile(filepath.Join(snapDir, "disk.img.fidx"), img, 0o600); err != nil {
		t.Fatal(err)
	}
	isum := sha256.Sum256(img)
	m.Files = append(m.Files, chunkfmt.ManifestFile{Filename: "disk.img.fidx", Size: int64(len(img)), CSum: hex.EncodeToString(isum[:])})
	mk, err := chunkfmt.LoadMasterKey(store.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	s.runRecoveryCheck(store)

	checks, err := bkp.ListChecks(store.Path, "host", "vmhost")
	if err != nil || len(checks) != 1 {
		t.Fatalf("ListChecks: %d %v", len(checks), err)
	}
	if c := checks[0]; c.Outcome != bkp.CheckOutcomeAllCameBack || !c.Sample || c.FilesChecked >= c.FilesTotal {
		t.Fatalf("want a passing sample that counts the disk image as not checked, got %+v", c)
	}
}

// From CodeRabbit's release review: a kept backup that loses only its
// index.json during a failed check is damage, not removal, and alerts.
func TestRecoveryCheckLostManifestIsNotTreatedAsRemoved(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	snapDir, digests := addSignedBackup(t, store.Path, "web01", "2026-05-03T12:00:00Z", map[string][]byte{
		"data/a.txt": []byte("contents a"),
	})
	for _, dig := range digests {
		if err := os.Remove(filepath.Join(store.Path, ".chunks", dig[:4], dig)); err != nil {
			t.Fatal(err)
		}
	}
	saved := afterRecoveryTargetChecked
	t.Cleanup(func() { afterRecoveryTargetChecked = saved })
	afterRecoveryTargetChecked = func(dir string) {
		if dir == snapDir {
			_ = os.Remove(filepath.Join(snapDir, "index.json"))
		}
	}
	s.runRecoveryCheck(store)
	if got := alerts(); len(got) != 1 {
		t.Fatalf("a backup that lost its index.json raised %d alert(s), want 1", len(got))
	}
}

// From CodeRabbit's release review: when one machine's result could not be
// saved, the run is retried soon even though another machine's was saved.
func TestRecoveryCheckRetriesWhenAnyResultWasNotSaved(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	addSignedBackup(t, store.Path, "alpha", "2026-05-02T10:00:00Z", map[string][]byte{"a.txt": []byte("a")})
	addSignedBackup(t, store.Path, "beta", "2026-05-02T10:00:00Z", map[string][]byte{"b.txt": []byte("b")})
	saved := recordCheck
	t.Cleanup(func() { recordCheck = saved })
	recordCheck = func(root string, rec bkp.CheckRecord) error {
		if rec.BackupID == "alpha" {
			return os.ErrPermission
		}
		return saved(root, rec)
	}
	now := time.Now()
	s.runRecoveryCheck(store)
	if !s.recoveryCheckDueFor(store, now.Add(recoveryCheckEmptyRetry+time.Minute)) {
		t.Fatal("a run with an unsaved result counted as the week's test restore")
	}
}

// From CodeRabbit's review of the fixes: a kept backup whose index.json
// vanishes after its files checked out is damaged, and alerts.
func TestRecoveryCheckManifestLostAfterAPassAlerts(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	snapDir, _ := addSignedBackup(t, store.Path, "web01", "2026-05-03T12:00:00Z", map[string][]byte{
		"data/a.txt": []byte("contents a"),
	})
	saved := afterRecoveryTargetChecked
	t.Cleanup(func() { afterRecoveryTargetChecked = saved })
	afterRecoveryTargetChecked = func(dir string) {
		if dir == snapDir {
			_ = os.Remove(filepath.Join(snapDir, "index.json"))
		}
	}
	s.runRecoveryCheck(store)
	if got := alerts(); len(got) != 1 {
		t.Fatalf("a kept backup that lost its index.json raised %d alert(s), want 1", len(got))
	}
}

// From the council's review of the fixes: when results keep failing to save,
// the retries back off instead of re-running every 15 minutes.
func TestRecoveryCheckRetriesBackOffWhileResultsCannotBeSaved(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	addSignedBackup(t, store.Path, "alpha", "2026-05-02T10:00:00Z", map[string][]byte{"a.txt": []byte("a")})
	saved := recordCheck
	t.Cleanup(func() { recordCheck = saved })
	recordCheck = func(string, bkp.CheckRecord) error { return os.ErrPermission }

	s.runRecoveryCheck(store)
	first := time.Now()
	if !s.recoveryCheckDueFor(store, first.Add(recoveryCheckEmptyRetry+time.Minute)) {
		t.Fatal("the first retry did not come after the short gap")
	}
	s.runRecoveryCheck(store)
	second := time.Now()
	if s.recoveryCheckDueFor(store, second.Add(recoveryCheckEmptyRetry+time.Minute)) {
		t.Fatal("a second failure to save was retried after the same short gap")
	}
	if !s.recoveryCheckDueFor(store, second.Add(2*recoveryCheckEmptyRetry+time.Minute)) {
		t.Fatal("the second retry did not come after twice the gap")
	}
}
