package scheduler

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// writeUnsignedBackup writes a backup as the server wrote them before backups
// were signed: a manifest with no signature.
func writeUnsignedBackup(t *testing.T, storePath string) {
	t.Helper()
	if _, err := chunkfmt.LoadOrCreateMasterKey(storePath); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(storePath, "host", "old-mac", "2026-06-06T00:41:20Z")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 6, 6, 0, 41, 20, 0, time.UTC)
	m := &chunkfmt.Manifest{BackupType: "host", BackupID: "old-mac", BackupTime: at, CreatedAt: at,
		PathFormat: chunkfmt.PathFormatEscaped, Encrypted: true}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
}

// A backup made before backups were signed cannot be test-restored, but that
// does not make it broken: verify accepts it unless signed backups are
// required, and the test restore says "could not check" the same way, with no
// alert, rather than a failure every week.
func TestRecoveryCheckUnsignedOldBackupCouldNotCheck(t *testing.T) {
	s, store, alerts := newJobFixture(t, t.Name())
	writeUnsignedBackup(t, store.Path)

	s.runRecoveryCheck(store)

	checks, err := bkp.ListChecks(store.Path, "host", "old-mac")
	if err != nil || len(checks) != 1 {
		t.Fatalf("checks = %v, %v; want 1", checks, err)
	}
	if checks[0].Outcome != bkp.CheckOutcomeCouldNotCheck || checks[0].Summary == "" {
		t.Fatalf("record = %+v, want could_not_check with a plain reason", checks[0])
	}
	if a := alerts(); len(a) != 0 {
		t.Fatalf("an unsigned old backup raised an alert: %v", a)
	}
}

// With signed backups required, an unsigned manifest is refused, as verify
// refuses it.
func TestRecoveryCheckUnsignedBackupFailsWhenSignaturesAreRequired(t *testing.T) {
	chunkfmt.SetRequireSignedManifests(true)
	t.Cleanup(func() { chunkfmt.SetRequireSignedManifests(false) })
	s, store, _ := newJobFixture(t, t.Name())
	writeUnsignedBackup(t, store.Path)

	s.runRecoveryCheck(store)

	checks, err := bkp.ListChecks(store.Path, "host", "old-mac")
	if err != nil || len(checks) != 1 {
		t.Fatalf("checks = %v, %v; want 1", checks, err)
	}
	if checks[0].Outcome != bkp.CheckOutcomeFailed {
		t.Fatalf("outcome = %q, want failed", checks[0].Outcome)
	}
}
