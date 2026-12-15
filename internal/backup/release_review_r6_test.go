package backup

import (
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Review-51 Major #1: a backup's passing storage check must survive a newer
// decisive recovery check plus repeated server could_not_check records.
func TestReadiness_PassingStorageCheckSurvivesDecisiveRecoveryAndCouldNotCheck(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-06T12:00:00Z"
	tuesday := "2026-04-07T12:00:00Z"

	t.Run("single sealed backup keeps passing storage check behind decisive recovery and 12 could_not_check", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "vault", tuesday, chunkfmt.PathFormatSealed, 25_000)

		recordCheckAt(t, root, now.Add(-14*24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h,
			Kind: CheckKindRecovery, Reporter: "vault-agent", KeyUsed: "password",
			FilesChecked: 20, FilesTotal: 20, BytesChecked: 25_000, DurationMS: 800,
			Outcome: CheckOutcomeAllCameBack,
		})
		for i := 0; i < maxChecksPerBackup+2; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(24-i)*time.Hour), CheckRecord{
				Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h,
				Kind: CheckKindRecovery, Reporter: "server", Outcome: CheckOutcomeCouldNotCheck,
			})
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerYes || !m.Green || m.State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want yes/true/ready",
				rep.Answer, m.Green, m.State, m.Reason)
		}
		if m.NewestStorageCheck == nil || m.NewestStorageCheck.Outcome != CheckOutcomeAllCameBack {
			t.Fatalf("NewestStorageCheck = %+v, want passing storage check retained", m.NewestStorageCheck)
		}
	})

	t.Run("two sealed backups stay ready when newer backup had storage pass, recovery pass, and 12 could_not_check before older backup checked", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "vault", monday, chunkfmt.PathFormatSealed, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "vault", tuesday, chunkfmt.PathFormatSealed, 25_000)

		// B2 (Tuesday): storage pass, then recovery pass, then 12 server could_not_check records.
		recordCheckAt(t, root, now.Add(-14*24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-13*24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h2,
			Kind: CheckKindRecovery, Reporter: "vault-agent", KeyUsed: "password",
			FilesChecked: 20, FilesTotal: 20, BytesChecked: 25_000, DurationMS: 800,
			Outcome: CheckOutcomeAllCameBack,
		})
		for i := 0; i < maxChecksPerBackup+2; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(48-i)*time.Hour), CheckRecord{
				Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h2,
				Kind: CheckKindRecovery, Reporter: "server", Outcome: CheckOutcomeCouldNotCheck,
			})
		}

		// Friday: agent checks older backup B1 (Monday), making B1 newest decisiveRecovery.
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "vault-agent", KeyUsed: "password",
			FilesChecked: 15, FilesTotal: 15, BytesChecked: 20_000, DurationMS: 600,
			Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerYes || !m.Green || m.State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want yes/true/ready",
				rep.Answer, m.Green, m.State, m.Reason)
		}
		if m.NewestStorageCheck == nil || m.NewestStorageCheck.Outcome != CheckOutcomeAllCameBack {
			t.Fatalf("NewestStorageCheck = %+v, want passing storage check retained", m.NewestStorageCheck)
		}
	})
}

// Review-51 Major #2: skipping older unsealed recovery passes on a sealed
// machine must not resurrect earlier unsealed recovery or storage failures that
// were already cleared by a later decisive full recovery pass on that same
// unsealed snapshot.
func TestReadiness_ClearedUnsealedFailuresNotResurrectedAfterSealing(t *testing.T) {
	now := time.Date(2026, 4, 16, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"
	wednesday := "2026-04-15T12:00:00Z"

	t.Run("cleared unsealed recovery failure stays cleared after switching to sealed", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "office", monday, chunkfmt.PathFormatEscaped, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "office", wednesday, chunkfmt.PathFormatSealed, 25_000)

		// Monday: S1 fails recovery check.
		recordCheckAt(t, root, now.Add(-72*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", FilesChecked: 10, FilesTotal: 10,
			FailedCount: 1, Outcome: CheckOutcomeFailed,
		})
		// Tuesday: S1 passes full recovery check, clearing Monday's failure.
		recordCheckAt(t, root, now.Add(-48*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", Sample: false,
			FilesChecked: 10, FilesTotal: 10, BytesChecked: 20_000, DurationMS: 400,
			Outcome: CheckOutcomeAllCameBack,
		})
		// Wednesday: sealed S2 passes storage check; no sealed recovery check yet.
		recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: wednesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if !m.Sealed {
			t.Fatal("expected Sealed = true")
		}
		if m.Green || m.State != MachineStateStorageOnly {
			t.Fatalf("got green=%v state=%q reason=%q, want false/storage_only", m.Green, m.State, m.Reason)
		}
	})

	t.Run("cleared unsealed storage failure stays cleared after switching to sealed without newer storage check", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "office", monday, chunkfmt.PathFormatEscaped, 20_000)
		_ = makeReadinessSnapshot(t, root, "host", "office", wednesday, chunkfmt.PathFormatSealed, 25_000)

		// Monday: S1 fails storage check.
		recordCheckAt(t, root, now.Add(-72*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeFailed,
		})
		// Tuesday: S1 passes full recovery check, clearing Monday's storage failure.
		recordCheckAt(t, root, now.Add(-48*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", Sample: false,
			FilesChecked: 10, FilesTotal: 10, BytesChecked: 20_000, DurationMS: 400,
			Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if m.Green || m.State != MachineStateStorageOnly {
			t.Fatalf("got green=%v state=%q reason=%q, want false/storage_only", m.Green, m.State, m.Reason)
		}
	})

	t.Run("sample unsealed pass does not clear earlier unsealed failure after switching to sealed", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "office", monday, chunkfmt.PathFormatEscaped, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "office", wednesday, chunkfmt.PathFormatSealed, 25_000)

		recordCheckAt(t, root, now.Add(-72*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", FilesChecked: 10, FilesTotal: 10,
			FailedCount: 1, Outcome: CheckOutcomeFailed,
		})
		recordCheckAt(t, root, now.Add(-48*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", Sample: true,
			FilesChecked: 2, FilesTotal: 10, BytesChecked: 4_000, DurationMS: 100,
			Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: wednesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if m.Green || m.State != MachineStateFailed {
			t.Fatalf("got green=%v state=%q reason=%q, want false/failed", m.Green, m.State, m.Reason)
		}
	})

	t.Run("keyless agent full unsealed pass does not clear earlier unsealed failure after switching to sealed", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "office", monday, chunkfmt.PathFormatEscaped, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "office", wednesday, chunkfmt.PathFormatSealed, 25_000)

		recordCheckAt(t, root, now.Add(-72*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", FilesChecked: 10, FilesTotal: 10,
			FailedCount: 1, Outcome: CheckOutcomeFailed,
		})
		recordCheckAt(t, root, now.Add(-48*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "office-agent", KeyUsed: "", Sample: false,
			FilesChecked: 10, FilesTotal: 10, BytesChecked: 20_000, DurationMS: 400,
			Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: wednesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if m.Green || m.State != MachineStateFailed {
			t.Fatalf("got green=%v state=%q reason=%q, want false/failed", m.Green, m.State, m.Reason)
		}
	})
}
