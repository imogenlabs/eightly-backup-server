package backup

import (
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// From the release review: a storage check that fails on the very backup that
// passed its recovery check, after that check, must turn the machine red.
func TestReadiness_StorageFailureAfterRecoveryOnSameBackupIsNotGreen(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	t1 := "2026-04-10T12:00:00Z"
	h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "server",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	recordCheckAt(t, root, now.Add(-1*24*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindStorage, Reporter: "server",
		Outcome: CheckOutcomeFailed, FailedCount: 1,
	})

	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Answer != ReadinessAnswerNo || len(rep.Machines) != 1 {
		t.Fatalf("answer = %q (%d machines), want no", rep.Answer, len(rep.Machines))
	}
	m := rep.Machines[0]
	if m.Green || m.State != MachineStateFailed {
		t.Fatalf("machine = green %v state %q reason %q, want failed", m.Green, m.State, m.Reason)
	}
}

// From the release review: an agent check made without the recovery key could
// not prove the backup's record was unchanged, so its pass does not count.
func TestReadiness_AgentPassWithoutKeyIsNotVerified(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	t1 := "2026-04-10T12:00:00Z"
	h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-1*24*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "laptop",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Answer == ReadinessAnswerYes || rep.Machines[0].Green {
		t.Fatalf("a keyless agent pass made the machine ready: %+v", rep.Machines[0])
	}

	// The same report made with the recovery key counts.
	recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "laptop", KeyUsed: "recovery_key",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	rep, err = Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green {
		t.Fatalf("an agent pass with the key did not count: %+v", rep.Machines[0])
	}
}

// From the second release review: an agent's keyless pass made after the
// server's own passing check does not hide that check.
func TestReadiness_KeylessAgentPassDoesNotHideAServerPass(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	t1 := "2026-04-10T12:00:00Z"
	h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "server",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "laptop",
		FilesChecked: 1, FilesTotal: 1, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Machines[0].Green {
		t.Fatalf("a keyless agent pass hid the server's pass: %+v", rep.Machines[0])
	}
}

// From the second release review: a sampled recovery check does not clear a
// failed storage check of the same backup, whenever that storage check ran,
// because the damage may be in a file the sample skipped.
func TestReadiness_SampledPassDoesNotClearAFailedStorageCheck(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	t1 := "2026-04-10T12:00:00Z"
	h1 := makeReadinessSnapshot(t, root, "host", "nas", t1, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "nas", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindStorage, Reporter: "server",
		Outcome: CheckOutcomeFailed, FailedCount: 1,
	})
	recordCheckAt(t, root, now.Add(-1*24*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "nas", BackupTime: t1,
		ManifestSHA256: h1, Kind: CheckKindRecovery, Reporter: "server",
		FilesChecked: 200, FilesTotal: 5000, Sample: true, BytesChecked: 10_000, DurationMS: 100,
		Outcome: CheckOutcomeAllCameBack,
	})
	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Machines[0].Green {
		t.Fatalf("a sampled pass cleared a failed storage check: %+v", rep.Machines[0])
	}
}
