package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Finding #2: a newly-sealed machine must not become ready based on a passing
// recovery check from an older unsealed snapshot or from reporter "server".
func TestReadiness_NewlySealedMachineIgnoresOlderUnsealedServerPass(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"
	tuesday := "2026-04-14T12:00:00Z"

	t.Run("older unsealed server pass does not make newly sealed machine ready", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "office", monday, chunkfmt.PathFormatEscaped, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "office", tuesday, chunkfmt.PathFormatSealed, 25_000)

		recordCheckAt(t, root, now.Add(-36*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", FilesChecked: 10, FilesTotal: 10,
			BytesChecked: 20_000, DurationMS: 500, Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: tuesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		if len(rep.Machines) != 1 {
			t.Fatalf("machines = %d, want 1", len(rep.Machines))
		}
		m := rep.Machines[0]
		if !m.Sealed {
			t.Fatal("expected Sealed = true")
		}
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateStorageOnly {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want no/false/storage_only",
				rep.Answer, m.Green, m.State, m.Reason)
		}
	})

	t.Run("older unsealed keyed agent pass does not make newly sealed machine ready", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "office", monday, chunkfmt.PathFormatEscaped, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "office", tuesday, chunkfmt.PathFormatSealed, 25_000)

		recordCheckAt(t, root, now.Add(-36*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "office-agent", KeyUsed: "recovery_key",
			FilesChecked: 10, FilesTotal: 10, BytesChecked: 20_000, DurationMS: 500,
			Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: tuesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateStorageOnly {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want no/false/storage_only",
				rep.Answer, m.Green, m.State, m.Reason)
		}
	})

	t.Run("older unsealed failure still blocks newly sealed machine until a sealed pass", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "office", monday, chunkfmt.PathFormatEscaped, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "office", tuesday, chunkfmt.PathFormatSealed, 25_000)

		recordCheckAt(t, root, now.Add(-36*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "server", FilesChecked: 10, FilesTotal: 10,
			FailedCount: 1, Outcome: CheckOutcomeFailed,
		})
		recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "office", BackupTime: tuesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if rep.Answer != ReadinessAnswerNo || m.Green || m.State != MachineStateFailed {
			t.Fatalf("got answer=%q green=%v state=%q reason=%q, want no/false/failed",
				rep.Answer, m.Green, m.State, m.Reason)
		}
	})
}

// Finding #3: ten+ server could_not_check records on a newer sealed snapshot
// must not evict its passing storage check and flip readiness to stale.
func TestReadiness_SealedNewerBackupStoragePassSurvivesServerCouldNotCheck(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"
	tuesday := "2026-04-14T12:00:00Z"

	t.Run("two sealed snapshots stay ready after 12 server could_not_check records on newer snapshot", func(t *testing.T) {
		root := t.TempDir()
		h1 := makeReadinessSnapshot(t, root, "host", "vault", monday, chunkfmt.PathFormatSealed, 20_000)
		h2 := makeReadinessSnapshot(t, root, "host", "vault", tuesday, chunkfmt.PathFormatSealed, 25_000)

		recordCheckAt(t, root, now.Add(-30*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: monday, ManifestSHA256: h1,
			Kind: CheckKindRecovery, Reporter: "vault-agent", KeyUsed: "password",
			FilesChecked: 20, FilesTotal: 20, BytesChecked: 20_000, DurationMS: 800,
			Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h2,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})
		for i := 0; i < maxChecksPerBackup+2; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(20-i)*time.Hour), CheckRecord{
				Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h2,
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
			t.Fatalf("NewestStorageCheck = %+v, want passing storage check", m.NewestStorageCheck)
		}
	})

	t.Run("single sealed snapshot keeps passing storage check after 12 server could_not_check records", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "vault", tuesday, chunkfmt.PathFormatSealed, 25_000)
		recordCheckAt(t, root, now.Add(-24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
		})
		for i := 0; i < maxChecksPerBackup+2; i++ {
			recordCheckAt(t, root, now.Add(-time.Duration(20-i)*time.Hour), CheckRecord{
				Datastore: "main", BackupType: "host", BackupID: "vault", BackupTime: tuesday, ManifestSHA256: h,
				Kind: CheckKindRecovery, Reporter: "server", Outcome: CheckOutcomeCouldNotCheck,
			})
		}

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if m.State != MachineStateStorageOnly {
			t.Fatalf("state = %q, want %q", m.State, MachineStateStorageOnly)
		}
		if m.NewestStorageCheck == nil || m.NewestStorageCheck.Outcome != CheckOutcomeAllCameBack {
			t.Fatalf("NewestStorageCheck = %+v, want passing storage check", m.NewestStorageCheck)
		}
		if !strings.Contains(m.Reason, "storage checked") {
			t.Fatalf("Reason = %q, want storage checked wording", m.Reason)
		}
	})
}

// Finding #8: scheduled verify must catch deleted or truncated .blob files
// (seal.blob, seal-archive-NNNN.blob) instead of skipping cached snapshots.
func TestVerifyScheduled_DetectsDeletedOrTruncatedSealBlobs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, snapDir string)
	}{
		{
			name: "deleted seal.blob",
			mutate: func(t *testing.T, snapDir string) {
				if err := os.Remove(filepath.Join(snapDir, chunkfmt.SealHeaderFile)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "truncated seal-archive-0001.blob",
			mutate: func(t *testing.T, snapDir string) {
				if err := os.Truncate(filepath.Join(snapDir, "seal-archive-0001.blob"), 3); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetVerified()
			t.Cleanup(resetVerified)
			root := t.TempDir()
			const ts = "2026-06-15T10:00:00Z"
			snapDir, _, _ := buildHandMadeSealedSnapshot(t, root, "vault", ts, true, [][]byte{
				[]byte("sealed-piece-bytes-for-scheduled-verify-test"),
			})

			res1, err := RunVerifyWithSessions(root, nil, nil, dueIn30, nil)
			if err != nil {
				t.Fatalf("first scheduled verify: %v", err)
			}
			if res1.SnapshotsChecked != 1 || len(res1.Errors) != 0 {
				t.Fatalf("first verify = %+v, want 1 checked and 0 errors", res1)
			}

			tc.mutate(t, snapDir)
			// Simulate a new process / another backup published so wholeRunSkip
			// does not short-circuit before per-snapshot indexFilesProblem runs.
			resetVerified()

			res2, err := RunVerifyWithSessions(root, nil, nil, dueIn30, nil)
			if err != nil {
				t.Fatalf("second scheduled verify: %v", err)
			}
			if res2.SnapshotsAlreadyVerified != 0 {
				t.Fatalf("second verify skipped damaged sealed snapshot (SnapshotsAlreadyVerified=%d)", res2.SnapshotsAlreadyVerified)
			}
			if len(res2.Errors) == 0 {
				t.Fatalf("second verify reported 0 errors after %s", tc.name)
			}
		})
	}
}

// Finding #15: a storage failure cleared by a newer decisive full recovery pass
// on the same backup must stay cleared even after 1 sample pass (untrimmed) or
// after the recovery pass ages past ReadinessWindow.
func TestReadiness_StorageFailureClearedByFullRecoveryPassBeforeSampleAndStale(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	monday := "2026-04-13T12:00:00Z"

	t.Run("storage fail then full recovery pass then 1 sample pass stays ready", func(t *testing.T) {
		root := t.TempDir()
		hash := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)

		recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: monday, ManifestSHA256: hash,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeFailed, Summary: "transient storage fail",
		})
		recordCheckAt(t, root, now.Add(-4*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: monday, ManifestSHA256: hash,
			Kind: CheckKindRecovery, Reporter: "server", Sample: false,
			FilesChecked: 10, FilesTotal: 10, BytesChecked: 10_000, DurationMS: 200,
			Outcome: CheckOutcomeAllCameBack,
		})
		recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: monday, ManifestSHA256: hash,
			Kind: CheckKindRecovery, Reporter: "server", Sample: true,
			FilesChecked: 2, FilesTotal: 10, BytesChecked: 2_000, DurationMS: 50,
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
	})

	t.Run("storage fail cleared by full recovery pass reports stale (not failed) once aged past window", func(t *testing.T) {
		root := t.TempDir()
		hash := makeReadinessSnapshot(t, root, "host", "laptop", monday, chunkfmt.PathFormatEscaped, 10_000)

		recordCheckAt(t, root, now.Add(-10*24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: monday, ManifestSHA256: hash,
			Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeFailed, Summary: "old storage fail",
		})
		recordCheckAt(t, root, now.Add(-9*24*time.Hour), CheckRecord{
			Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: monday, ManifestSHA256: hash,
			Kind: CheckKindRecovery, Reporter: "server", Sample: false,
			FilesChecked: 10, FilesTotal: 10, BytesChecked: 10_000, DurationMS: 200,
			Outcome: CheckOutcomeAllCameBack,
		})

		rep, err := Readiness(root, now)
		if err != nil {
			t.Fatalf("Readiness: %v", err)
		}
		m := rep.Machines[0]
		if m.Green || m.State != MachineStateStale {
			t.Fatalf("got green=%v state=%q reason=%q, want false/stale", m.Green, m.State, m.Reason)
		}
	})
}
