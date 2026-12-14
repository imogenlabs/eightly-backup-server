package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// From CodeRabbit's release review: when a backup's index.json is damaged, the
// server's own failed check of it is saved, so the history shows the failure.
// An agent still cannot report on a manifest the server cannot read.
func TestRecordCheckSavesServerFailureOnDamagedManifest(t *testing.T) {
	root := t.TempDir()
	snap := filepath.Join(root, "host", "laptop", "2026-04-10T12:00:00Z")
	if err := os.MkdirAll(snap, 0o700); err != nil {
		t.Fatal(err)
	}
	damaged := []byte(`{"backup-type":"host","backup-id":"lap`)
	if err := os.WriteFile(filepath.Join(snap, "index.json"), damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(damaged)
	rec := CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: "2026-04-10T12:00:00Z",
		ManifestSHA256: hex.EncodeToString(sum[:]), Kind: CheckKindStorage, Reporter: "server",
		Outcome: CheckOutcomeFailed, FailedCount: 1, Summary: "index.json cannot be read",
	}
	if err := RecordCheck(root, rec); err != nil {
		t.Fatalf("the server's failure on a damaged manifest was not saved: %v", err)
	}
	agent := rec
	agent.Kind, agent.Reporter = CheckKindRecovery, "laptop"
	if err := RecordCheck(root, agent); err == nil {
		t.Fatal("an agent report on a manifest the server cannot read was accepted")
	}
	pass := rec
	pass.Outcome = CheckOutcomeAllCameBack
	if err := RecordCheck(root, pass); err == nil {
		t.Fatal("a pass on a manifest that cannot be read was accepted")
	}
}

// From CodeRabbit's release review: a newer backup whose index.json is damaged
// still counts as a backup, so an older backup's pass cannot make it ready.
func TestReadinessCountsANewerBackupWithADamagedManifest(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	t1 := "2026-04-10T12:00:00Z"
	h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-1*24*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "server",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	newer := filepath.Join(root, "host", "laptop", "2026-04-14T12:00:00Z")
	if err := os.MkdirAll(newer, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newer, "index.json"), []byte(`{"backup-ty`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Answer == ReadinessAnswerYes {
		t.Fatalf("a damaged newer backup was left out: %+v", rep.Machines)
	}
}

// From CodeRabbit's release review: a full verify of many backups saves its
// storage checks in batches, not by rewriting the whole history once per
// backup.
func TestVerifySavesStorageChecksInBatches(t *testing.T) {
	dir, cs := setupVerifyStore(t)
	chunk := []byte("batched-storage-check-chunk")
	dig := hexDigest(chunk)
	if _, err := cs.PutChunk(dig, chunk); err != nil {
		t.Fatal(err)
	}
	fidx := indexBytes(t, []string{dig}, ".fidx")
	const n = 30
	for i := 0; i < n; i++ {
		createSnapshot(t, dir, "host", "box1", time.Date(2026, 5, 1, 0, i, 0, 0, time.UTC).Format(time.RFC3339),
			map[string][]byte{"file.fidx": fidx}, 1)
	}
	writes := 0
	saved := afterChecksWrite
	t.Cleanup(func() { afterChecksWrite = saved })
	afterChecksWrite = func() { writes++ }

	if _, err := RunVerifyWithSessions(dir, nil, nil, VerifyOptions{Full: true, Datastore: "main"}, nil); err != nil {
		t.Fatal(err)
	}
	checks, err := ListChecks(dir, "host", "box1")
	if err != nil || len(checks) != n {
		t.Fatalf("saved %d storage checks (%v), want %d", len(checks), err, n)
	}
	if writes > 2 {
		t.Fatalf("the check history was rewritten %d times for %d backups", writes, n)
	}
}

// From CodeRabbit's release review: when the datastore's state file cannot be
// read, saving a new fact keeps a copy of the old file instead of losing it.
func TestUpdateStateKeepsACopyOfAnUnreadableStateFile(t *testing.T) {
	root := t.TempDir()
	old := []byte(`{"last_gc_time": "2026-01-0`)
	if err := os.WriteFile(filepath.Join(root, stateFile), old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RecordRecoveryKeyConfirmed(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stateFile+".damaged-") {
			if b, _ := os.ReadFile(filepath.Join(root, e.Name())); string(b) == string(old) {
				return
			}
		}
	}
	t.Fatal("the unreadable state file was replaced without keeping a copy")
}

// From CodeRabbit's release review: a check of a backup that is not in the
// list readiness just read (published after the scan, or without a manifest)
// does not decide the answer.
func TestReadinessIgnoresChecksOfBackupsNotInItsList(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	makeReadinessSnapshot(t, root, "host", "laptop", "2026-04-10T12:00:00Z", chunkfmt.PathFormatEscaped, 10_000)
	tB := "2026-04-14T12:00:00Z"
	hB := makeReadinessSnapshot(t, root, "host", "laptop", tB, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: tB,
		ManifestSHA256: hB, Kind: CheckKindRecovery, Reporter: "server",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	// B is not in the list readiness reads: its manifest is not there.
	if err := os.Remove(filepath.Join(root, "host", "laptop", tB, "index.json")); err != nil {
		t.Fatal(err)
	}
	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Answer == ReadinessAnswerYes {
		t.Fatalf("a check of a backup not in the list made the answer Yes: %+v", rep.Machines)
	}
}

// From CodeRabbit's review of the fixes: a backup that passed its recovery
// check and then had its index.json damaged cannot make the machine ready.
func TestReadinessDamagedManifestOnTheTestedBackupIsNotReady(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	t1 := "2026-04-10T12:00:00Z"
	h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "server",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	if err := os.WriteFile(filepath.Join(root, "host", "laptop", t1, "index.json"), []byte(`{"bac`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Answer == ReadinessAnswerYes || rep.Machines[0].Green {
		t.Fatalf("a backup with a damaged index.json made the machine ready: %+v", rep.Machines[0])
	}
}

// From CodeRabbit's review of the fixes: a failed storage check is saved at
// once, not held in the batch while verify works through other backups, and
// every batched record keeps the time its check finished.
func TestVerifySavesFailuresAtOnceAndKeepsCheckTimes(t *testing.T) {
	root := t.TempDir()
	b := &storageCheckBatch{datastorePath: root}
	h := makeReadinessSnapshot(t, root, "host", "laptop", "2026-04-10T12:00:00Z", chunkfmt.PathFormatEscaped, 10)
	h2 := makeReadinessSnapshot(t, root, "host", "laptop", "2026-04-11T12:00:00Z", chunkfmt.PathFormatEscaped, 10)
	finished := time.Date(2026, 4, 12, 9, 0, 0, 0, time.UTC)
	prev := checksNow
	t.Cleanup(func() { checksNow = prev })
	checksNow = func() time.Time { return finished }
	b.add(&CheckRecord{Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: "2026-04-10T12:00:00Z",
		ManifestSHA256: h, Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack})
	b.add(&CheckRecord{Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: "2026-04-11T12:00:00Z",
		ManifestSHA256: h2, Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeFailed, FailedCount: 1})
	checksNow = func() time.Time { return finished.Add(time.Hour) } // the batch is saved later

	recs, err := ListChecks(root, "host", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("after a failure, %d record(s) saved, want both saved at once", len(recs))
	}
	for _, r := range recs {
		if !r.ReceivedAt.Equal(finished) {
			t.Fatalf("record time = %v, want the time its check finished %v", r.ReceivedAt, finished)
		}
	}
}

// From the council's review of the fixes: a state file that cannot be read
// for a reason other than damage (a disk or permission error) is left alone
// and the error returned; only a damaged file is set aside and replaced.
func TestUpdateStateLeavesAnUnreadableFileAloneOnAReadError(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, stateFile)
	if err := os.Mkdir(path, 0o700); err != nil { // reading a folder fails
		t.Fatal(err)
	}
	if err := RecordRecoveryKeyConfirmed(root, time.Now()); err == nil {
		t.Fatal("a read error was hidden and the state replaced")
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		t.Fatalf("the unreadable state was replaced: %v", err)
	}
}

// From the council's review of the fixes: a newest backup folder that has
// lost its index.json (and is not an upload in progress) still counts, so an
// older backup's pass cannot answer Yes over it.
func TestReadinessCountsANewerBackupThatLostItsManifest(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	t1 := "2026-04-10T12:00:00Z"
	h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "server",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	newer := filepath.Join(root, "host", "laptop", "2026-04-14T12:00:00Z")
	if err := os.MkdirAll(newer, 0o700); err != nil {
		t.Fatal(err)
	}
	idx := filepath.Join(newer, "file.didx")
	if err := os.WriteFile(idx, []byte("index"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-48 * time.Hour)
	if err := os.Chtimes(idx, old, old); err != nil {
		t.Fatal(err)
	}
	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Answer == ReadinessAnswerYes {
		t.Fatalf("a newer backup with no index.json was left out: %+v", rep.Machines)
	}

	// A fresh folder without index.json is an upload in progress: not counted.
	if err := os.Chtimes(idx, now, now); err != nil {
		t.Fatal(err)
	}
	if rep, err = Readiness(root, now); err != nil || rep.Answer != ReadinessAnswerYes {
		t.Fatalf("an upload in progress blocked the answer: %v %+v", err, rep)
	}
}
