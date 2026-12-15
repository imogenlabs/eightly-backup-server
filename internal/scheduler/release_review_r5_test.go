package scheduler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// Finding #26.5: the server's could_not_check summary for a sealed backup must
// use "sealing password or sealing recovery key" wording, not "passphrase".
func TestRecoveryCheck_SealedSummaryUsesSealingPasswordWording(t *testing.T) {
	storePath := t.TempDir()
	const ts = "2026-06-15T10:00:00Z"
	snapDir := filepath.Join(storePath, "host", "vault", ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "vault",
		BackupTime: time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC),
		PathFormat: chunkfmt.PathFormatSealed,
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	store := ds.TestConfig("main", storePath)
	rec, ok := checkOneBackup(store, recoveryTarget{
		backupType: "host",
		backupID:   "vault",
		backupTime: ts,
		snapDir:    snapDir,
	}, nil, false, false, nil)
	if !ok {
		t.Fatal("checkBackup returned ok=false")
	}
	if rec.Outcome != bkp.CheckOutcomeCouldNotCheck {
		t.Fatalf("Outcome = %q, want %q", rec.Outcome, bkp.CheckOutcomeCouldNotCheck)
	}
	if strings.Contains(strings.ToLower(rec.Summary), "passphrase") {
		t.Fatalf("Summary still uses passphrase wording: %q", rec.Summary)
	}
	if !strings.Contains(rec.Summary, "sealing password or sealing recovery key") {
		t.Fatalf("Summary = %q, want 'sealing password or sealing recovery key'", rec.Summary)
	}
}
