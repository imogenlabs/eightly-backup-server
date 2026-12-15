package backup

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestChecks_StandingStorageFailureRetainedPastCap(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"

	newStore := func(t *testing.T) (string, string) {
		t.Helper()
		root := t.TempDir()
		hash := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)
		return root, hash
	}

	storageCheck := func(hash string, outcome CheckOutcome, summary string) CheckRecord {
		return CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindStorage,
			Reporter:       "server",
			Outcome:        outcome,
			Summary:        summary,
		}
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

	fullPass := func(hash, reporter, keyUsed, summary string) CheckRecord {
		return CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     monday,
			ManifestSHA256: hash,
			Kind:           CheckKindRecovery,
			Reporter:       reporter,
			KeyUsed:        keyUsed,
			Sample:         false,
			FilesChecked:   10,
			FilesTotal:     10,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
			Summary:        summary,
		}
	}

	recoveryFail := func(hash, summary string) CheckRecord {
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
			Outcome:        CheckOutcomeFailed,
			FailedCount:    1,
			Summary:        summary,
		}
	}

	t.Run("storage failure followed by ten sample passes stays in history and blocks readiness", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-15*time.Hour), storageCheck(hash, CheckOutcomeFailed, "missing chunk"))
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
		if last.Kind != CheckKindStorage || last.Outcome != CheckOutcomeFailed || last.Summary != "missing chunk" {
			t.Fatalf("last record = %+v, want standing storage failure at end", last)
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, "storage check") {
			t.Fatalf("Reason = %q, want storage check failure reason", m.Reason)
		}
	})

	t.Run("storage failure followed by ten sample passes then passing storage check is dropped and ready", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-15*time.Hour), storageCheck(hash, CheckOutcomeFailed, "missing chunk"))
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}
		recordCheckAt(t, root, now.Add(-1*time.Hour), storageCheck(hash, CheckOutcomeAllCameBack, "storage ok"))

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup {
			t.Fatalf("len(list) = %d, want %d (cleared storage failure should be dropped)", len(list), maxChecksPerBackup)
		}
		for _, r := range list {
			if r.Kind == CheckKindStorage && r.Outcome == CheckOutcomeFailed {
				t.Fatalf("cleared storage failure still in history: %+v", r)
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

	t.Run("storage failure then passing storage check then ten sample passes is dropped and ready", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-16*time.Hour), storageCheck(hash, CheckOutcomeFailed, "cleared storage failure"))
		recordCheckAt(t, root, now.Add(-14*time.Hour), storageCheck(hash, CheckOutcomeAllCameBack, "storage ok"))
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
		for _, r := range list {
			if r.Kind == CheckKindStorage && r.Outcome == CheckOutcomeFailed {
				t.Fatalf("cleared storage failure still in history: %+v", r)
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

	t.Run("storage failure cleared by newer full recovery pass is dropped and ready", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-16*time.Hour), storageCheck(hash, CheckOutcomeFailed, "cleared storage failure"))
		recordCheckAt(t, root, now.Add(-14*time.Hour), fullPass(hash, "server", "", "full pass"))
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup {
			t.Fatalf("len(list) = %d, want %d (cleared storage failure should be dropped)", len(list), maxChecksPerBackup)
		}
		for _, r := range list {
			if r.Kind == CheckKindStorage && r.Outcome == CheckOutcomeFailed {
				t.Fatalf("cleared storage failure still in history: %+v", r)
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

	t.Run("storage failure followed by ten sample passes then full recovery pass is dropped and ready", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-15*time.Hour), storageCheck(hash, CheckOutcomeFailed, "cleared storage failure"))
		for i := 1; i <= 10; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(12-i)*time.Hour), samplePass(hash, i))
		}
		recordCheckAt(t, root, now.Add(-1*time.Hour), fullPass(hash, "server", "", "full pass"))

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup)
		}
		for _, r := range list {
			if r.Kind == CheckKindStorage && r.Outcome == CheckOutcomeFailed {
				t.Fatalf("cleared storage failure still in history: %+v", r)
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

	t.Run("keyless agent full recovery pass does not clear a standing storage failure", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-16*time.Hour), storageCheck(hash, CheckOutcomeFailed, "standing storage failure"))
		recordCheckAt(t, root, now.Add(-14*time.Hour), fullPass(hash, "laptop", "", "keyless full pass"))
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
		if last.Kind != CheckKindStorage || last.Outcome != CheckOutcomeFailed {
			t.Fatalf("last record = %+v, want standing storage failure retained", last)
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want failed", rep.Answer, m.Green, m.State, m.Reason)
		}
		if !strings.Contains(m.Reason, "storage check") {
			t.Fatalf("Reason = %q, want storage check failure reason", m.Reason)
		}
	})

	t.Run("standing recovery failure and standing storage failure both survive", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-20*time.Hour), storageCheck(hash, CheckOutcomeFailed, "older storage failure"))
		recordCheckAt(t, root, now.Add(-19*time.Hour), storageCheck(hash, CheckOutcomeFailed, "newest storage failure"))
		recordCheckAt(t, root, now.Add(-18*time.Hour), recoveryFail(hash, "standing recovery failure"))

		for i := 1; i <= 15; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(17-i)*time.Hour), samplePass(hash, i))
			list, err := ListChecks(root, "host", "laptop")
			if err != nil {
				t.Fatalf("ListChecks after pass #%d: %v", i, err)
			}
			if len(list) > maxChecksPerBackup+2 {
				t.Fatalf("after pass #%d: len(list) = %d, must never exceed %d", i, len(list), maxChecksPerBackup+2)
			}
		}

		list, err := ListChecks(root, "host", "laptop")
		if err != nil {
			t.Fatalf("ListChecks: %v", err)
		}
		if len(list) != maxChecksPerBackup+2 {
			t.Fatalf("len(list) = %d, want %d", len(list), maxChecksPerBackup+2)
		}
		tail := list[maxChecksPerBackup:]
		if tail[0].Kind != CheckKindRecovery || tail[0].Outcome != CheckOutcomeFailed || tail[0].Summary != "standing recovery failure" {
			t.Fatalf("tail[0] = %+v, want standing recovery failure", tail[0])
		}
		if tail[1].Kind != CheckKindStorage || tail[1].Outcome != CheckOutcomeFailed || tail[1].Summary != "newest storage failure" {
			t.Fatalf("tail[1] = %+v, want newest standing storage failure", tail[1])
		}
	})

	t.Run("could_not_check storage record is never kept as a failure", func(t *testing.T) {
		root, hash := newStore(t)
		recordCheckAt(t, root, now.Add(-15*time.Hour), storageCheck(hash, CheckOutcomeCouldNotCheck, "storage could not check"))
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
		for _, r := range list {
			if r.Kind == CheckKindStorage {
				t.Fatalf("could_not_check storage record should not be kept past cap: %+v", r)
			}
		}
	})
}
