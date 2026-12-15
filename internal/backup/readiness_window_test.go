package backup

import (
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestReadinessWithin_MonthlyWindow(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	snapTime := "2026-03-20T12:00:00Z"

	root := t.TempDir()
	h := makeReadinessSnapshot(t, root, "host", "laptop", snapTime, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-20*24*time.Hour), CheckRecord{
		Datastore:      "main",
		BackupType:     "host",
		BackupID:       "laptop",
		BackupTime:     snapTime,
		ManifestSHA256: h,
		Kind:           CheckKindRecovery,
		Reporter:       "server",
		FilesChecked:   5,
		FilesTotal:     5,
		BytesChecked:   10_000,
		DurationMS:     100,
		Outcome:        CheckOutcomeAllCameBack,
	})

	// With a 31-day monthly window, a 20-day-old passing recovery check is ready.
	repMonthly, err := ReadinessWithin(root, now, 31*24*time.Hour)
	if err != nil {
		t.Fatalf("ReadinessWithin(31d): %v", err)
	}
	if repMonthly.Answer != ReadinessAnswerYes {
		t.Fatalf("monthly Answer = %q, want %q (line=%q)", repMonthly.Answer, ReadinessAnswerYes, repMonthly.Line)
	}
	wantMonthlyLine := "Yes: every machine's backups came back in a test in the last 31 days"
	if repMonthly.Line != wantMonthlyLine {
		t.Fatalf("monthly Line = %q, want %q", repMonthly.Line, wantMonthlyLine)
	}
	if len(repMonthly.Machines) != 1 || !repMonthly.Machines[0].Green || repMonthly.Machines[0].State != MachineStateReady {
		t.Fatalf("monthly machine = %+v, want ready", repMonthly.Machines)
	}

	// With the 7-day window (via Readiness and ReadinessWithin), the same check is stale.
	repDefault, err := Readiness(root, now)
	if err != nil {
		t.Fatalf("Readiness: %v", err)
	}
	if repDefault.Answer != ReadinessAnswerNo {
		t.Fatalf("default Answer = %q, want %q", repDefault.Answer, ReadinessAnswerNo)
	}
	wantStale7 := "laptop: no test restore in the last 7 days"
	if repDefault.Line != wantStale7 {
		t.Fatalf("default Line = %q, want %q", repDefault.Line, wantStale7)
	}
	if len(repDefault.Machines) != 1 || repDefault.Machines[0].Green || repDefault.Machines[0].State != MachineStateStale || repDefault.Machines[0].Reason != wantStale7 {
		t.Fatalf("default machine = %+v, want stale with %q", repDefault.Machines, wantStale7)
	}

	rep7, err := ReadinessWithin(root, now, ReadinessWindow)
	if err != nil {
		t.Fatalf("ReadinessWithin(7d): %v", err)
	}
	if rep7.Answer != repDefault.Answer || rep7.Line != repDefault.Line || rep7.Machines[0].State != repDefault.Machines[0].State {
		t.Fatalf("ReadinessWithin(7d) = %+v, want same as Readiness = %+v", rep7, repDefault)
	}
}

func TestReadinessWithin_WindowText(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	snapTime := "2026-03-01T12:00:00Z"

	t.Run("stale past 31-day window names 31 days", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "laptop", snapTime, chunkfmt.PathFormatEscaped, 10_000)
		recordCheckAt(t, root, now.Add(-32*24*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     snapTime,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := ReadinessWithin(root, now, 31*24*time.Hour)
		if err != nil {
			t.Fatalf("ReadinessWithin: %v", err)
		}
		want := "laptop: no test restore in the last 31 days"
		if rep.Answer != ReadinessAnswerNo || rep.Line != want || rep.Machines[0].State != MachineStateStale || rep.Machines[0].Reason != want {
			t.Fatalf("got answer=%q line=%q state=%q reason=%q, want stale %q", rep.Answer, rep.Line, rep.Machines[0].State, rep.Machines[0].Reason, want)
		}
	})

	t.Run("unchecked machine with 31-day window names 31 days", func(t *testing.T) {
		root := t.TempDir()
		_ = makeReadinessSnapshot(t, root, "host", "laptop", snapTime, chunkfmt.PathFormatEscaped, 10_000)

		rep, err := ReadinessWithin(root, now, 31*24*time.Hour)
		if err != nil {
			t.Fatalf("ReadinessWithin: %v", err)
		}
		want := "laptop: no test restore in the last 31 days"
		if rep.Answer != ReadinessAnswerNo || rep.Line != want || rep.Machines[0].State != MachineStateUnchecked || rep.Machines[0].Reason != want {
			t.Fatalf("got answer=%q line=%q state=%q reason=%q, want unchecked %q", rep.Answer, rep.Line, rep.Machines[0].State, rep.Machines[0].Reason, want)
		}
	})

	t.Run("stale keyless agent pass with 31-day window names 31 days", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "laptop", snapTime, chunkfmt.PathFormatEscaped, 10_000)
		recordCheckAt(t, root, now.Add(-32*24*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     snapTime,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "laptop",
			FilesChecked:   5,
			FilesTotal:     5,
			BytesChecked:   10_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep, err := ReadinessWithin(root, now, 31*24*time.Hour)
		if err != nil {
			t.Fatalf("ReadinessWithin: %v", err)
		}
		want := "laptop: no test restore in the last 31 days"
		if rep.Answer != ReadinessAnswerNo || rep.Line != want || rep.Machines[0].State != MachineStateStale || rep.Machines[0].Reason != want {
			t.Fatalf("got answer=%q line=%q state=%q reason=%q, want stale %q", rep.Answer, rep.Line, rep.Machines[0].State, rep.Machines[0].Reason, want)
		}
	})

	t.Run("ready answer line varies cleanly for 7, 8, and 31 days with sample suffix", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "laptop", snapTime, chunkfmt.PathFormatEscaped, 10_000)
		recordCheckAt(t, root, now.Add(-24*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       "laptop",
			BackupTime:     snapTime,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     100,
			Outcome:        CheckOutcomeAllCameBack,
		})

		rep7, err := ReadinessWithin(root, now, 7*24*time.Hour)
		if err != nil {
			t.Fatalf("ReadinessWithin(7d): %v", err)
		}
		want7 := "Yes: every machine's backups came back in a test this week. 1 was checked by sample, not every file."
		if rep7.Line != want7 {
			t.Fatalf("7d Line = %q, want %q", rep7.Line, want7)
		}

		rep8, err := ReadinessWithin(root, now, 8*24*time.Hour)
		if err != nil {
			t.Fatalf("ReadinessWithin(8d): %v", err)
		}
		want8 := "Yes: every machine's backups came back in a test in the last 8 days. 1 was checked by sample, not every file."
		if rep8.Line != want8 {
			t.Fatalf("8d Line = %q, want %q", rep8.Line, want8)
		}

		rep31, err := ReadinessWithin(root, now, 31*24*time.Hour)
		if err != nil {
			t.Fatalf("ReadinessWithin(31d): %v", err)
		}
		want31 := "Yes: every machine's backups came back in a test in the last 31 days. 1 was checked by sample, not every file."
		if rep31.Line != want31 {
			t.Fatalf("31d Line = %q, want %q", rep31.Line, want31)
		}
	})
}
