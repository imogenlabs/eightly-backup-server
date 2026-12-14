package backup

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestChecks_StandingRecoveryFailureRetainedPastCap(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"

	newStore := func(t *testing.T) (string, string) {
		t.Helper()
		root := t.TempDir()
		hash := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		recordCheckAt(t, root, now.Add(-24*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        CheckOutcomeAllCameBack,
		})
		return root, hash
	}

	samplePass := func(hash string, n int) CheckRecord {
		return CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
			Summary:        fmt.Sprintf("sample pass #%d", n),
		}
	}

	sampleFail := func(hash, reporter, keyUsed string, outcome CheckOutcome, summary string) CheckRecord {
		rec := CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindRecovery,
			Reporter:       reporter,
			KeyUsed:        keyUsed,
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        outcome,
			Summary:        summary,
		}
		if outcome == CheckOutcomeFailed {
			rec.FailedCount = 1
		}
		if outcome == CheckOutcomeLeftOff {
			rec.LeftOffCount = 1
		}
		return rec
	}

	t.Run("nine passing samples after failure stays failed", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-12*time.Hour), sampleFail(hash, "server", "", CheckOutcomeFailed, "initial failure"))
		for i := 1; i <= 9; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(11-i)*time.Hour), samplePass(hash, i))
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup)
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, monday) || !strings.Contains(m.Reason, "failed") {
			t.Fatalf("Reason = %q, want it to name %s and failed", m.Reason, monday)
		}
	})

	t.Run("ten passing samples after failure keeps failure in history and stays failed", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-15*time.Hour), sampleFail(hash, "server", "", CheckOutcomeFailed, "standing failure"))
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup+1 {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup+1)
		}
		last := list[len(list)-1]
		if last.Outcome != CheckOutcomeFailed || last.Summary != "standing failure" {
			t.Fatalf("last record = %+v, want standing failure at end", last)
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, monday) || !strings.Contains(m.Reason, "failed") {
			t.Fatalf("Reason = %q, want it to name %s and failed", m.Reason, monday)
		}
	})

	t.Run("keyless left_off then ten sample passes keeps left_off and stays failed", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-15*time.Hour), sampleFail(hash, "laptop", "", CheckOutcomeLeftOff, "keyless left off"))
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup+1 {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup+1)
		}
		if list[len(list)-1].Outcome != CheckOutcomeLeftOff {
			t.Fatalf("last record outcome = %q, want %q", list[len(list)-1].Outcome, CheckOutcomeLeftOff)
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, monday) || !strings.Contains(m.Reason, "left files off") {
			t.Fatalf("Reason = %q, want it to name %s and left files off", m.Reason, monday)
		}
	})

	t.Run("failure then keyless full pass then ten sample passes keeps failure", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-16*time.Hour), sampleFail(hash, "server", "", CheckOutcomeFailed, "standing failure"))
		recordCheckAt(t, root, now.Add(-14*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			KeyUsed:        "",
			Sample:         false,
			FilesChecked:   10,
			FilesTotal:     10,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
			Summary:        "keyless full pass",
		})
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup+1 {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup+1)
		}
		if list[len(list)-1].Outcome != CheckOutcomeFailed {
			t.Fatalf("last record = %+v, want standing failure retained", list[len(list)-1])
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
	})

	t.Run("failure then full pass then ten sample passes drops failure and is ready", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-16*time.Hour), sampleFail(hash, "server", "", CheckOutcomeFailed, "cleared failure"))
		recordCheckAt(t, root, now.Add(-14*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         false,
			FilesChecked:   10,
			FilesTotal:     10,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
			Summary:        "full pass",
		})
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup {
			t.Fatalf("len(list) = %d, want %d (cleared failure should be dropped)", len(list), maxChecksPerBackup)
		}
		for _, r := range list {
			if r.Outcome == CheckOutcomeFailed {
				t.Fatalf("cleared failure still in history: %+v", r)
			}
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerYes || !m.Green || m.State != MachineStateReady {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want ready", rep.Answer, m.Green, m.State, m.Reason)
		}
	})

	t.Run("could_not_check never counts as a standing failure", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-15*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Outcome:        CheckOutcomeCouldNotCheck,
			Summary:        "could not check",
		})
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup)
		}
	})

	t.Run("history never exceeds 11 records across multiple failures and many sample passes", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-20*time.Hour), sampleFail(hash, "server", "", CheckOutcomeFailed, "older failure"))
		recordCheckAt(t, root, now.Add(-19*time.Hour), sampleFail(hash, "server", "", CheckOutcomeLeftOff, "newer failure"))

		for i := 1; i <= 15; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(18-i)*time.Hour), samplePass(hash, i))
			list, err := ListChecks(root, "host", "laptop")
			if err != nil {
				t.Fatalf("ListChecks after pass #%d: %v", i, err)
			}
			if len(list) > maxChecksPerBackup+1 {
				t.Fatalf("after pass #%d: len(list) = %d, must never exceed %d", i, len(list), maxChecksPerBackup+1)
			}
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup+1 {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup+1)
		}
		last := list[len(list)-1]
		if last.Outcome != CheckOutcomeLeftOff || last.Summary != "newer failure" {
			t.Fatalf("last record = %+v, want newest standing failure retained", last)
		}
	})
}
