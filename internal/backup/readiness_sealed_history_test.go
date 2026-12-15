package backup

import (
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// The server writes a could_not_check recovery record for a sealed backup on
// every scheduled or manual test restore. Ten of them must not push the
// agent's keyed passing check out of the backup's history while it is still
// fresh, or the machine drops from ready although nothing changed.
func TestReadiness_SealedPassSurvivesManyServerCouldNotCheck(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	ts := "2026-04-14T12:00:00Z"
	root := t.TempDir()
	h := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 25_000)
	recordCheckAt(t, root, now.Add(-30*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: ts, ManifestSHA256: h,
		Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
	})
	agentAt := now.Add(-24 * time.Hour)
	recordCheckAt(t, root, agentAt, CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: ts, ManifestSHA256: h,
		Kind: CheckKindRecovery, Reporter: "office-agent", KeyUsed: "password",
		FilesChecked: 42, FilesTotal: 42, BytesChecked: 25_000, DurationMS: 1200,
		Outcome: CheckOutcomeAllCameBack,
	})
	for i := 0; i < maxChecksPerBackup+2; i++ {
		recordCheckAt(t, root, now.Add(-time.Duration(20-i)*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: ts, ManifestSHA256: h,
			Kind: CheckKindRecovery, Reporter: "server", Outcome: CheckOutcomeCouldNotCheck,
			Summary: "this backup is sealed; only the machine with its passphrase can run a recovery check",
		})
	}

	recs, err := ListChecks(root, "host", "office")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	kept := false
	for _, r := range recs {
		if r.Reporter == "office-agent" && r.Outcome == CheckOutcomeAllCameBack {
			kept = true
		}
	}
	if !kept {
		t.Fatalf("the agent's passing check was dropped from the history (%d records kept)", len(recs))
	}

	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatalf("Readiness: %v", err)
	}
	if len(rep.Machines) != 1 || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
		t.Fatalf("machine = %+v, want ready and green", rep.Machines)
	}
}

// When a sealed machine's only agent pass is unproven, the row's reason tells
// the owner what to run. A newer server could_not_check must not replace that
// record in the row, or the dashboard hides the reason.
func TestReadiness_SealedUnprovenPassReportedOverServerCouldNotCheck(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	ts := "2026-04-14T12:00:00Z"
	root := t.TempDir()
	h := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 25_000)
	recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: ts, ManifestSHA256: h,
		Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
	})
	agentAt := now.Add(-6 * time.Hour)
	recordCheckAt(t, root, agentAt, CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: ts, ManifestSHA256: h,
		Kind: CheckKindRecovery, Reporter: "office-agent",
		FilesChecked: 42, FilesTotal: 42, Outcome: CheckOutcomeAllCameBack,
	})
	recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: ts, ManifestSHA256: h,
		Kind: CheckKindRecovery, Reporter: "server", Outcome: CheckOutcomeCouldNotCheck,
	})

	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatalf("Readiness: %v", err)
	}
	m := rep.Machines[0]
	if m.Green {
		t.Fatal("an unproven pass made the machine green")
	}
	if m.NewestRecoveryCheck == nil || m.NewestRecoveryCheck.Reporter != "office-agent" || m.NewestRecoveryCheck.Outcome != CheckOutcomeAllCameBack {
		t.Fatalf("NewestRecoveryCheck = %+v, want the agent's unproven pass", m.NewestRecoveryCheck)
	}
	if !strings.Contains(m.Reason, "sealing password") {
		t.Fatalf("Reason = %q, want it to say to use the sealing password", m.Reason)
	}
}
