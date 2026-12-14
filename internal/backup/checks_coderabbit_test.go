package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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
