package backup

import (
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestReadiness_OlderPassDoesNotHideNewerFailure(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"
	tuesday := "2026-04-14T12:00:00Z"

	t.Run("older backup pass after newer backup failure is failed", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		hTue := makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000)

		// Tuesday passes its storage check.
		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		// Recovery check of Tuesday fails (received first).
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   12_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		// Recovery check of Monday passes (received later).
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			KeyUsed:        "recovery_key",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo {
			t.Fatalf("Answer = %q, want %q (line=%q)", rep.Answer, ReadinessAnswerNo, rep.Line)
		}
		if len(rep.Machines) != 1 {
			t.Fatalf("len(Machines) = %d, want 1", len(rep.Machines))
		}
		m := rep.Machines[0]
		if m.Green {
			t.Fatalf("Green = true, want false (state=%q reason=%q)", m.State, m.Reason)
		}
		if m.State != MachineStateFailed {
			t.Fatalf("State = %q, want %q (reason=%q)", m.State, MachineStateFailed, m.Reason)
		}
		if !strings.Contains(m.Reason, tuesday) || !strings.Contains(m.Reason, "failed") {
			t.Fatalf("Reason = %q, want it to name %s and failed", m.Reason, tuesday)
		}
	})

	t.Run("older backup pass after newer backup left_off is failed", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		hTue := makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		// Keyless agent failure/left_off still counts.
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   12_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeLeftOff,
			LeftOffCount:   1,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo {
			t.Fatalf("Answer = %q, want %q", rep.Answer, ReadinessAnswerNo)
		}
		m := rep.Machines[0]
		if m.Green || m.State != MachineStateFailed {
			t.Fatalf("got green=%v state=%q reason=%q, want failed", m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, tuesday) || !strings.Contains(m.Reason, "left files off") {
			t.Fatalf("Reason = %q, want it to name %s and left files off", m.Reason, tuesday)
		}
	})

	t.Run("later pass of the failed newer backup clears the failure", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		hTue := makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   12_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			KeyUsed:        "recovery_key",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})
		// Later pass of Tuesday clears the failure.
		recordCheckAt(t, root, now.Add(-30*time.Minute), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   12_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})

	t.Run("failure on older backup does not block later pass on newer backup", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		hTue := makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000)

		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   12_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})

	t.Run("keyless agent pass on failed backup never clears failure", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		hTue := makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   12_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		// Keyless agent pass on Tuesday must not clear Tuesday's failure.
		recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			KeyUsed:        "",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   12_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo || rep.Machines[0].Green || rep.Machines[0].State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}

		// Even with an older passing recovery check on Monday received later,
		// the keyless agent pass on Tuesday still does not clear Tuesday's failure.
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err = Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo || rep.Machines[0].Green || rep.Machines[0].State != MachineStateFailed {
			t.Fatalf("after older pass: got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})

	t.Run("could_not_check on newer backup does not block older pass", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		hTue := makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     tuesday,
			ManifestSHA256: hTue,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Outcome:        CheckOutcomeCouldNotCheck,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})
}

func TestReadiness_SamplePassDoesNotClearSameBackupFailure(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"
	tuesday := "2026-04-14T12:00:00Z"

	t.Run("failure followed by sample pass on same backup stays failed", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo {
			t.Fatalf("Answer = %q, want %q (line=%q)", rep.Answer, ReadinessAnswerNo, rep.Line)
		}
		m := rep.Machines[0]
		if m.Green || m.State != MachineStateFailed {
			t.Fatalf("got green=%v state=%q reason=%q, want failed", m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, monday) || !strings.Contains(m.Reason, "failed") {
			t.Fatalf("Reason = %q, want it to name %s and failed", m.Reason, monday)
		}
	})

	t.Run("left_off followed by sample pass on same backup stays failed", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeLeftOff,
			LeftOffCount:   1,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo {
			t.Fatalf("Answer = %q, want %q (line=%q)", rep.Answer, ReadinessAnswerNo, rep.Line)
		}
		m := rep.Machines[0]
		if m.Green || m.State != MachineStateFailed {
			t.Fatalf("got green=%v state=%q reason=%q, want failed", m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, monday) || !strings.Contains(m.Reason, "left files off") {
			t.Fatalf("Reason = %q, want it to name %s and left files off", m.Reason, monday)
		}
	})

	t.Run("failure followed by keyless full pass and sample pass stays failed", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			KeyUsed:        "",
			Sample:         false,
			FilesChecked:   10,
			FilesTotal:     10,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerNo || rep.Machines[0].Green || rep.Machines[0].State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
		if !strings.Contains(rep.Machines[0].Reason, monday) {
			t.Fatalf("Reason = %q, want it to name %s", rep.Machines[0].Reason, monday)
		}
	})

	t.Run("failure followed by full pass on same backup is ready", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         false,
			FilesChecked:   10,
			FilesTotal:     10,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})

	t.Run("failure then full pass then sample pass on same backup is ready", func(t *testing.T) {
		root := t.TempDir()
		hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
		})
		recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         false,
			FilesChecked:   10,
			FilesTotal:     10,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hMon,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})

	for _, newerSample := range []bool{false, true} {
		name := "older sample failure and sample pass cleared by newer backup full pass"
		if newerSample {
			name = "older sample failure and sample pass cleared by newer backup sample pass"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			hMon := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
			hTue := makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000)

			recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
				Datastore:      "main",
				BackupType:     "host",
				BackupID:       "laptop",
				BackupTime:     tuesday,
				ManifestSHA256: hTue,
				Kind:           CheckKindStorage,
				Reporter:       "server",
				Outcome:        CheckOutcomeAllCameBack,
			})
			recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
				Datastore:      "main",
				BackupType:     "host",
				BackupID:       "laptop",
				BackupTime:     monday,
				ManifestSHA256: hMon,
				Kind:           CheckKindRecovery,
				Reporter:       "server",
				Sample:         true,
				FilesChecked:   2,
				FilesTotal:     10,
				BytesChecked:   2_000,
				DurationMS:     100,
				Outcome:        CheckOutcomeFailed,
				FailedCount:    1,
			})
			recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
				Datastore:      "main",
				BackupType:     "host",
				BackupID:       "laptop",
				BackupTime:     monday,
				ManifestSHA256: hMon,
				Kind:           CheckKindRecovery,
				Reporter:       "server",
				Sample:         true,
				FilesChecked:   2,
				FilesTotal:     10,
				BytesChecked:   2_000,
				DurationMS:     100,
				Outcome:        CheckOutcomeAllCameBack,
			})
			filesChecked := int64(10)
			bytesChecked := int64(12_000)
			if newerSample {
				filesChecked = 2
				bytesChecked = 2_400
			}
			recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
				Datastore:      "main",
				BackupType:     "host",
				BackupID:       "laptop",
				BackupTime:     tuesday,
				ManifestSHA256: hTue,
				Kind:           CheckKindRecovery,
				Reporter:       "server",
				Sample:         newerSample,
				FilesChecked:   filesChecked,
				FilesTotal:     10,
				BytesChecked:   bytesChecked,
				DurationMS:     100,
				Outcome:        CheckOutcomeAllCameBack,
			})

			rep, err := Readiness(root, now)
			if err != nil {
				t.Fatalf("Readiness: %v", err)
			}
			if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
				t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
			}
		})
	}
}

func TestReadiness_NewerPassClearsOlderFailure(t *testing.T) {
	now := time.Date(2026, 4, 16, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"
	tuesday := "2026-04-14T12:00:00Z"
	wednesday := "2026-04-15T12:00:00Z"

	setupThreeDays := func(t *testing.T) (string, map[string]string) {
		t.Helper()
		root := t.TempDir()
		hashes := map[string]string{
			monday:    makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000),
			tuesday:   makeReadinessSnapshot(t, root, "host", "laptop", tuesday, chunkfmt.PathFormatEscaped, 12_000),
			wednesday: makeReadinessSnapshot(t, root, "host", "laptop", wednesday, chunkfmt.PathFormatEscaped, 14_000),
		}
		for _, day := range []string{monday, tuesday, wednesday} {
			recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
				Datastore:      "main",
				BackupType:     "host",
				BackupID:       "laptop",
				BackupTime:     day,
				ManifestSHA256: hashes[day],
				Kind:           CheckKindStorage,
				Reporter:       "server",
				Outcome:        CheckOutcomeAllCameBack,
			})
		}
		return root, hashes
	}

	recordRec := func(t *testing.T, root string, at time.Time, day, hash, reporter, keyUsed string, sample bool, outcome CheckOutcome) {
		t.Helper()
		rec := CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     day,
			ManifestSHA256: hash,
			Kind:           CheckKindRecovery,
			Reporter:       reporter,
			KeyUsed:        keyUsed,
			Sample:         sample,
			FilesChecked:   5,
			FilesTotal:     10,
			BytesChecked:   5_000,
			DurationMS:     100,
			Outcome:        outcome,
		}
		if outcome == CheckOutcomeFailed {
			rec.FailedCount = 1
		}
		recordCheckAt(t, root, at, rec)
	}

	t.Run("tuesday fails, wednesday passes, monday passes is ready", func(t *testing.T) {
		root, h := setupThreeDays(t)
		recordRec(t, root, now.Add(-4*time.Hour), tuesday, h[tuesday], "server", "", false, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-2*time.Hour), wednesday, h[wednesday], "server", "", false, CheckOutcomeAllCameBack)
		recordRec(t, root, now.Add(-1*time.Hour), monday, h[monday], "laptop", "recovery_key", false, CheckOutcomeAllCameBack)

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})

	t.Run("tuesday fails, wednesday sample passes, monday passes is ready", func(t *testing.T) {
		root, h := setupThreeDays(t)
		recordRec(t, root, now.Add(-4*time.Hour), tuesday, h[tuesday], "server", "", false, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-2*time.Hour), wednesday, h[wednesday], "server", "", true, CheckOutcomeAllCameBack)
		recordRec(t, root, now.Add(-1*time.Hour), monday, h[monday], "laptop", "recovery_key", false, CheckOutcomeAllCameBack)

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if rep.Answer != ReadinessAnswerYes || !rep.Machines[0].Green || rep.Machines[0].State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, rep.Machines[0].Green, rep.Machines[0].State, rep.Machines[0].Reason)
		}
	})

	t.Run("tuesday fails, monday passes, nothing on wednesday is failed", func(t *testing.T) {
		root, h := setupThreeDays(t)
		recordRec(t, root, now.Add(-4*time.Hour), tuesday, h[tuesday], "server", "", false, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-1*time.Hour), monday, h[monday], "laptop", "recovery_key", false, CheckOutcomeAllCameBack)

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, tuesday) {
			t.Fatalf("Reason = %q, want it to name %s", m.Reason, tuesday)
		}
	})

	t.Run("tuesday fails, wednesday passes then fails later, monday passes is failed", func(t *testing.T) {
		root, h := setupThreeDays(t)
		recordRec(t, root, now.Add(-4*time.Hour), tuesday, h[tuesday], "server", "", false, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-3*time.Hour), wednesday, h[wednesday], "server", "", false, CheckOutcomeAllCameBack)
		recordRec(t, root, now.Add(-2*time.Hour), wednesday, h[wednesday], "server", "", false, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-1*time.Hour), monday, h[monday], "laptop", "recovery_key", false, CheckOutcomeAllCameBack)

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, wednesday) {
			t.Fatalf("Reason = %q, want it to name %s", m.Reason, wednesday)
		}
	})

	t.Run("tuesday fails, wednesday keyless agent pass, monday passes is failed", func(t *testing.T) {
		root, h := setupThreeDays(t)
		recordRec(t, root, now.Add(-4*time.Hour), tuesday, h[tuesday], "server", "", false, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-2*time.Hour), wednesday, h[wednesday], "laptop", "", false, CheckOutcomeAllCameBack)
		recordRec(t, root, now.Add(-1*time.Hour), monday, h[monday], "server", "", false, CheckOutcomeAllCameBack)

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, tuesday) {
			t.Fatalf("Reason = %q, want it to name %s", m.Reason, tuesday)
		}
	})

	t.Run("tuesday fails, wednesday fails then sample passes, monday passes is failed", func(t *testing.T) {
		root, h := setupThreeDays(t)
		recordRec(t, root, now.Add(-5*time.Hour), tuesday, h[tuesday], "server", "", false, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-4*time.Hour), wednesday, h[wednesday], "server", "", true, CheckOutcomeFailed)
		recordRec(t, root, now.Add(-2*time.Hour), wednesday, h[wednesday], "server", "", true, CheckOutcomeAllCameBack)
		recordRec(t, root, now.Add(-1*time.Hour), monday, h[monday], "server", "", false, CheckOutcomeAllCameBack)

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, wednesday) {
			t.Fatalf("Reason = %q, want it to name %s", m.Reason, wednesday)
		}
	})
}
