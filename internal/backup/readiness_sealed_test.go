package backup

import (
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestReadiness_SealedAgentChecksNotHiddenByServerCouldNotCheck(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	ts := "2026-04-14T12:00:00Z"

	t.Run("passing agent check stays reported after newer server could_not_check", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 25_000)
		agentAt := now.Add(-6 * time.Hour)
		recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "office",
			BackupTime:     ts,
			ManifestSHA256: h,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, agentAt, CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "office",
			BackupTime:     ts,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "office-agent",
			KeyUsed:        "password",
			FilesChecked:   42,
			FilesTotal:     42,
			BytesChecked:   25_000,
			DurationMS:     1200,
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "office",
			BackupTime:     ts,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Outcome:        CheckOutcomeCouldNotCheck,
			Summary:        "this backup is sealed; only the machine with its passphrase can run a recovery check",
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || len(rep.Machines) != 1 {
			t.Fatalf("Answer = %q (%d machines), want yes/1", rep.Answer, len(rep.Machines))
		}
		m := rep.Machines[0]
		if !m.Green || !m.Sealed || m.State != MachineStateReady {
			t.Fatalf("got green=%v sealed=%v state=%q, want true/true/%q", m.Green, m.Sealed, m.State, MachineStateReady)
		}
		if m.NewestRecoveryCheck == nil {
			t.Fatal("NewestRecoveryCheck = nil, want agent's passing record")
		}
		if m.NewestRecoveryCheck.Outcome != CheckOutcomeAllCameBack ||
			m.NewestRecoveryCheck.Reporter != "office-agent" ||
			!m.NewestRecoveryCheck.ReceivedAt.Equal(agentAt) {
			t.Fatalf("NewestRecoveryCheck = %+v, want outcome=%q reporter=office-agent received_at=%v",
				m.NewestRecoveryCheck, CheckOutcomeAllCameBack, agentAt)
		}
	})

	t.Run("failing agent check stays reported after newer server could_not_check", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 25_000)
		agentAt := now.Add(-6 * time.Hour)
		recordCheckAt(t, root, agentAt, CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "office",
			BackupTime:     ts,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "office-agent",
			KeyUsed:        "password",
			FilesChecked:   42,
			FilesTotal:     42,
			BytesChecked:   25_000,
			DurationMS:     900,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    3,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "office",
			BackupTime:     ts,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Outcome:        CheckOutcomeCouldNotCheck,
			Summary:        "this backup is sealed; only the machine with its passphrase can run a recovery check",
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo || len(rep.Machines) != 1 {
			t.Fatalf("Answer = %q (%d machines), want no/1", rep.Answer, len(rep.Machines))
		}
		m := rep.Machines[0]
		if m.Green || !m.Sealed || m.State != MachineStateFailed {
			t.Fatalf("got green=%v sealed=%v state=%q, want false/true/%q", m.Green, m.Sealed, m.State, MachineStateFailed)
		}
		if m.NewestRecoveryCheck == nil {
			t.Fatal("NewestRecoveryCheck = nil, want agent's failing record")
		}
		if m.NewestRecoveryCheck.Outcome != CheckOutcomeFailed ||
			m.NewestRecoveryCheck.Reporter != "office-agent" ||
			m.NewestRecoveryCheck.FailedCount != 3 ||
			!m.NewestRecoveryCheck.ReceivedAt.Equal(agentAt) {
			t.Fatalf("NewestRecoveryCheck = %+v, want outcome=%q reporter=office-agent failed_count=3 received_at=%v",
				m.NewestRecoveryCheck, CheckOutcomeFailed, agentAt)
		}
	})

	t.Run("sealed keyless agent pass gives sealed check command wording", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 25_000)
		recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "office",
			BackupTime:     ts,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "office-agent",
			KeyUsed:        "",
			FilesChecked:   10,
			FilesTotal:     10,
			BytesChecked:   25_000,
			DurationMS:     500,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if m.Green || !m.Sealed || m.State != MachineStateUnchecked {
			t.Fatalf("got green=%v sealed=%v state=%q, want false/true/%q", m.Green, m.Sealed, m.State, MachineStateUnchecked)
		}
		want := "run ebs-agent check with the sealing password or -seal-recovery-key"
		if !strings.Contains(m.Reason, want) {
			t.Fatalf("Reason = %q, want substring %q", m.Reason, want)
		}
		if strings.Contains(m.Reason, "-keyfile") {
			t.Fatalf("sealed Reason should not mention -keyfile: %q", m.Reason)
		}
	})
}
