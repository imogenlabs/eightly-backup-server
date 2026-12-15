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
