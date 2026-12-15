package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func makeReadinessSnapshot(t *testing.T, storeRoot, bType, bID, bTime string, pathFormat int, fileSizes ...uint64) string {
	t.Helper()
	snapDir := filepath.Join(storeRoot, bType, bID, bTime)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, sz := range fileSizes {
		name := filepath.Join(snapDir, "file"+string(rune('a'+i))+".didx")
		writeDidx(t, name, sz)
	}
	parsedTime, err := time.Parse(time.RFC3339, bTime)
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately put a misleading Manifest.TotalSize so tests prove
	// Readiness reads real index sizes, never Manifest.TotalSize.
	m := &chunkfmt.Manifest{
		BackupType: bType,
		BackupID:   bID,
		BackupTime: parsedTime,
		CreatedAt:  parsedTime,
		TotalSize:  123,
		PathFormat: pathFormat,
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func recordCheckAt(t *testing.T, storeRoot string, at time.Time, rec CheckRecord) {
	t.Helper()
	prev := checksNow
	checksNow = func() time.Time { return at }
	defer func() { checksNow = prev }()
	if err := RecordCheck(storeRoot, rec); err != nil {
		t.Fatalf("RecordCheck(%s/%s/%s %s): %v", rec.BackupType, rec.BackupID, rec.BackupTime, rec.Kind, err)
	}
}

func TestReadiness_Cases(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)

	t1Str := "2026-04-10T12:00:00Z"
	t2Str := "2026-04-14T12:00:00Z"

	tests := []struct {
		name              string
		setup             func(t *testing.T, root string)
		wantAnswer        ReadinessAnswer
		wantLine          string
		wantGreen         bool
		wantSampleChecked bool
		wantSealed        bool
		wantState         MachineReadinessState
		wantSampleCount   int
		wantSizeBytes     int64
		wantEstSeconds    *int64
	}{
		{
			name: "green full recovery check and storage check on newer backup",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1Str, chunkfmt.PathFormatEscaped, 50_000_000)
				h2 := makeReadinessSnapshot(t, root, "host", "laptop", t2Str, chunkfmt.PathFormatEscaped, 60_000_000, 40_000_000)
				recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "laptop",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					FilesChecked:   5,
					FilesTotal:     5,
					BytesChecked:   20_000_000,
					DurationMS:     2000, // 10 MB/s -> 100 MB takes 10s
					Outcome:        CheckOutcomeAllCameBack,
				})
				recordCheckAt(t, root, now.Add(-1*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "laptop",
					BackupTime:     t2Str,
					ManifestSHA256: h2,
					Kind:           CheckKindStorage,
					Reporter:       "server",
					Outcome:        CheckOutcomeAllCameBack,
				})
			},
			wantAnswer:        ReadinessAnswerYes,
			wantLine:          "Yes: every machine's backups came back in a test this week",
			wantGreen:         true,
			wantSampleChecked: false,
			wantSealed:        false,
			wantState:         MachineStateReady,
			wantSizeBytes:     100_000_000,
			wantEstSeconds:    ptrInt64(10),
		},
		{
			name: "recovery check 8 days old is not green",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "nas", t1Str, chunkfmt.PathFormatEscaped, 10_000)
				recordCheckAt(t, root, now.Add(-8*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "nas",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					FilesChecked:   1,
					FilesTotal:     1,
					BytesChecked:   10_000,
					DurationMS:     100,
					Outcome:        CheckOutcomeAllCameBack,
				})
			},
			wantAnswer:     ReadinessAnswerNo,
			wantLine:       "nas: no test restore in the last 7 days",
			wantGreen:      false,
			wantState:      MachineStateStale,
			wantSizeBytes:  10_000,
			wantEstSeconds: ptrInt64(1),
		},
		{
			name: "newer backup without a storage check is not green",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1Str, chunkfmt.PathFormatEscaped, 5_000)
				_ = makeReadinessSnapshot(t, root, "host", "laptop", t2Str, chunkfmt.PathFormatEscaped, 8_000)
				recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "laptop",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					FilesChecked:   1,
					FilesTotal:     1,
					BytesChecked:   5_000,
					DurationMS:     1000,
					Outcome:        CheckOutcomeAllCameBack,
				})
			},
			wantAnswer:     ReadinessAnswerNo,
			wantLine:       "laptop: a newer backup has not had a storage check yet",
			wantGreen:      false,
			wantState:      MachineStateStale,
			wantSizeBytes:  8_000,
			wantEstSeconds: ptrInt64(2),
		},
		{
			name: "newer backup whose storage check failed is not green",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1Str, chunkfmt.PathFormatEscaped, 5_000)
				h2 := makeReadinessSnapshot(t, root, "host", "laptop", t2Str, chunkfmt.PathFormatEscaped, 8_000)
				recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "laptop",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					FilesChecked:   1,
					FilesTotal:     1,
					BytesChecked:   5_000,
					DurationMS:     1000,
					Outcome:        CheckOutcomeAllCameBack,
				})
				recordCheckAt(t, root, now.Add(-1*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "laptop",
					BackupTime:     t2Str,
					ManifestSHA256: h2,
					Kind:           CheckKindStorage,
					Reporter:       "server",
					Outcome:        CheckOutcomeFailed,
				})
			},
			wantAnswer:     ReadinessAnswerNo,
			wantLine:       "laptop: a newer backup failed its storage check",
			wantGreen:      false,
			wantState:      MachineStateFailed,
			wantSizeBytes:  8_000,
			wantEstSeconds: ptrInt64(2),
		},
		{
			name: "sample recovery check is green and noted in answer line",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "workstation", t1Str, chunkfmt.PathFormatEscaped, 40_000)
				recordCheckAt(t, root, now.Add(-24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "workstation",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					Sample:         true,
					FilesChecked:   2,
					FilesTotal:     20,
					BytesChecked:   4_000,
					DurationMS:     1000,
					Outcome:        CheckOutcomeAllCameBack,
				})
			},
			wantAnswer:        ReadinessAnswerYes,
			wantLine:          "Yes: every machine's backups came back in a test this week. 1 was checked by sample, not every file.",
			wantGreen:         true,
			wantSampleChecked: true,
			wantSampleCount:   1,
			wantState:         MachineStateReady,
			wantSizeBytes:     40_000,
			wantEstSeconds:    ptrInt64(10),
		},
		{
			name: "sealed machine with only a storage check is storage_only and never yes",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "office", t1Str, chunkfmt.PathFormatSealed, 25_000)
				recordCheckAt(t, root, now.Add(-12*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "office",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindStorage,
					Reporter:       "server",
					Outcome:        CheckOutcomeAllCameBack,
				})
			},
			wantAnswer:     ReadinessAnswerNo,
			wantLine:       "office: storage checked; recovery not yet checked",
			wantGreen:      false,
			wantSealed:     true,
			wantState:      MachineStateStorageOnly,
			wantSizeBytes:  25_000,
			wantEstSeconds: nil,
		},
		{
			name: "could_not_check standalone is neither a pass nor a failure",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "studio", t1Str, chunkfmt.PathFormatEscaped, 12_000)
				recordCheckAt(t, root, now.Add(-6*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "studio",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					Outcome:        CheckOutcomeCouldNotCheck,
				})
			},
			wantAnswer:     ReadinessAnswerNo,
			wantLine:       "studio: last test restore could not be completed",
			wantGreen:      false,
			wantState:      MachineStateUnchecked,
			wantSizeBytes:  12_000,
			wantEstSeconds: nil,
		},
		{
			name: "could_not_check after a valid recovery check does not turn green into failure",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "studio", t1Str, chunkfmt.PathFormatEscaped, 12_000)
				recordCheckAt(t, root, now.Add(-2*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "studio",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					FilesChecked:   3,
					FilesTotal:     3,
					BytesChecked:   6_000,
					DurationMS:     1000,
					Outcome:        CheckOutcomeAllCameBack,
				})
				recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "studio",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					Outcome:        CheckOutcomeCouldNotCheck,
				})
			},
			wantAnswer:     ReadinessAnswerYes,
			wantLine:       "Yes: every machine's backups came back in a test this week",
			wantGreen:      true,
			wantState:      MachineStateReady,
			wantSizeBytes:  12_000,
			wantEstSeconds: ptrInt64(2),
		},
		{
			name: "agent claimed_at in the future does not make an 8-day-old check fresh",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "traveler", t1Str, chunkfmt.PathFormatSealed, 15_000)
				futureClaimed := now.Add(48 * time.Hour)
				recordCheckAt(t, root, now.Add(-8*24*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "traveler",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "traveler",
					ClaimedAt:      &futureClaimed,
					FilesChecked:   5,
					FilesTotal:     5,
					BytesChecked:   15_000,
					DurationMS:     500,
					Outcome:        CheckOutcomeAllCameBack,
				})
			},
			wantAnswer:     ReadinessAnswerNo,
			wantLine:       "traveler: no test restore in the last 7 days",
			wantGreen:      false,
			wantSealed:     true,
			wantState:      MachineStateStale,
			wantSizeBytes:  15_000,
			wantEstSeconds: nil, // agent measurement is not a server recovery check
		},
		{
			name: "failed recovery check reports failure line",
			setup: func(t *testing.T, root string) {
				h1 := makeReadinessSnapshot(t, root, "host", "laptop", t1Str, chunkfmt.PathFormatEscaped, 20_000)
				recordCheckAt(t, root, now.Add(-1*time.Hour), CheckRecord{
					Datastore:      "main",
					BackupType:     "host",
					BackupID:       "laptop",
					BackupTime:     t1Str,
					ManifestSHA256: h1,
					Kind:           CheckKindRecovery,
					Reporter:       "server",
					FilesChecked:   10,
					FilesTotal:     10,
					BytesChecked:   20_000,
					DurationMS:     2000,
					Outcome:        CheckOutcomeFailed,
					FailedPaths:    []string{"/etc/hosts"},
					FailedCount:    1,
				})
			},
			wantAnswer:     ReadinessAnswerNo,
			wantLine:       "laptop: the last test restore failed",
			wantGreen:      false,
			wantState:      MachineStateFailed,
			wantSizeBytes:  20_000,
			wantEstSeconds: ptrInt64(2),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.setup(t, root)

			rep, err := Readiness(root, now)
			if err != nil {
				t.Fatalf("Readiness: %v", err)
			}
			if rep.Answer != tc.wantAnswer {
				t.Errorf("Answer = %q, want %q", rep.Answer, tc.wantAnswer)
			}
			if rep.Line != tc.wantLine {
				t.Errorf("Line = %q, want %q", rep.Line, tc.wantLine)
			}
			if rep.SampleCheckedCount != tc.wantSampleCount {
				t.Errorf("SampleCheckedCount = %d, want %d", rep.SampleCheckedCount, tc.wantSampleCount)
			}
			if len(rep.Machines) != 1 {
				t.Fatalf("len(Machines) = %d, want 1", len(rep.Machines))
			}
			m := rep.Machines[0]
			if m.Green != tc.wantGreen {
				t.Errorf("Green = %v, want %v", m.Green, tc.wantGreen)
			}
			if m.SampleChecked != tc.wantSampleChecked {
				t.Errorf("SampleChecked = %v, want %v", m.SampleChecked, tc.wantSampleChecked)
			}
			if m.Sealed != tc.wantSealed {
				t.Errorf("Sealed = %v, want %v", m.Sealed, tc.wantSealed)
			}
			if m.State != tc.wantState {
				t.Errorf("State = %q, want %q", m.State, tc.wantState)
			}
			if m.NewestBackup.SizeBytes != tc.wantSizeBytes {
				t.Errorf("SizeBytes = %d, want %d", m.NewestBackup.SizeBytes, tc.wantSizeBytes)
			}
			if tc.wantEstSeconds == nil {
				if m.EstimatedRestoreSeconds != nil {
					t.Errorf("EstimatedRestoreSeconds = %d, want nil", *m.EstimatedRestoreSeconds)
				}
			} else {
				if m.EstimatedRestoreSeconds == nil {
					t.Errorf("EstimatedRestoreSeconds = nil, want %d", *tc.wantEstSeconds)
				} else if *m.EstimatedRestoreSeconds != *tc.wantEstSeconds {
					t.Errorf("EstimatedRestoreSeconds = %d, want %d", *m.EstimatedRestoreSeconds, *tc.wantEstSeconds)
				}
			}
		})
	}
}

func TestReadiness_MultipleMachinesSampleCountAndConfirmedAt(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	ts := "2026-04-14T08:00:00Z"

	for _, id := range []string{"box1", "box2", "box3"} {
		h := makeReadinessSnapshot(t, root, "host", id, ts, chunkfmt.PathFormatEscaped, 10_000)
		recordCheckAt(t, root, now.Add(-24*time.Hour), CheckRecord{
			Datastore:      "main",
			BackupType:     "host",
			BackupID:       id,
			BackupTime:     ts,
			ManifestSHA256: h,
			Kind:           CheckKindRecovery,
			Reporter:       "server",
			Sample:         true,
			FilesChecked:   2,
			FilesTotal:     10,
			BytesChecked:   2_000,
			DurationMS:     1000,
			Outcome:        CheckOutcomeAllCameBack,
		})
	}
	hFull := makeReadinessSnapshot(t, root, "host", "box4", ts, chunkfmt.PathFormatEscaped, 10_000)
	recordCheckAt(t, root, now.Add(-24*time.Hour), CheckRecord{
		Datastore:      "main",
		BackupType:     "host",
		BackupID:       "box4",
		BackupTime:     ts,
		ManifestSHA256: hFull,
		Kind:           CheckKindRecovery,
		Reporter:       "server",
		Sample:         false,
		FilesChecked:   10,
		FilesTotal:     10,
		BytesChecked:   10_000,
		DurationMS:     1000,
		Outcome:        CheckOutcomeAllCameBack,
	})

	confirmed := now.Add(-3 * time.Hour)
	if err := RecordRecoveryKeyConfirmed(root, confirmed); err != nil {
		t.Fatalf("RecordRecoveryKeyConfirmed: %v", err)
	}

	rep, err := Readiness(root, now)
	if err != nil {
		t.Fatalf("Readiness: %v", err)
	}
	if rep.Answer != ReadinessAnswerYes {
		t.Fatalf("Answer = %q, want yes", rep.Answer)
	}
	wantLine := "Yes: every machine's backups came back in a test this week. 3 were checked by sample, not every file."
	if rep.Line != wantLine {
		t.Fatalf("Line = %q, want %q", rep.Line, wantLine)
	}
	if rep.RecoveryKeyConfirmedAt == nil || !rep.RecoveryKeyConfirmedAt.Equal(confirmed) {
		t.Fatalf("RecoveryKeyConfirmedAt = %v, want %v", rep.RecoveryKeyConfirmedAt, confirmed)
	}

	// Adding one storage-only sealed machine must flip answer to no.
	hSealed := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 5_000)
	recordCheckAt(t, root, now.Add(-time.Hour), CheckRecord{
		Datastore:      "main",
		BackupType:     "host",
		BackupID:       "office",
		BackupTime:     ts,
		ManifestSHA256: hSealed,
		Kind:           CheckKindStorage,
		Reporter:       "server",
		Outcome:        CheckOutcomeAllCameBack,
	})
	rep2, err := Readiness(root, now)
	if err != nil {
		t.Fatalf("Readiness with storage-only machine: %v", err)
	}
	if rep2.Answer != ReadinessAnswerNo {
		t.Fatalf("Answer = %q, want no while any machine is storage-only", rep2.Answer)
	}
	if rep2.Line != "office: storage checked; recovery not yet checked" {
		t.Fatalf("Line = %q, want office storage-only line", rep2.Line)
	}
}

func TestReadiness_EmptyDatastore(t *testing.T) {
	root := t.TempDir()
	rep, err := Readiness(root, time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Readiness: %v", err)
	}
	if rep.Answer != ReadinessAnswerNo {
		t.Fatalf("Answer = %q, want no for empty datastore", rep.Answer)
	}
	if len(rep.Machines) != 0 {
		t.Fatalf("len(Machines) = %d, want 0", len(rep.Machines))
	}
}

func TestReadiness_SealedWithCouldNotCheckIsStorageOnly(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	ts := "2026-04-14T12:00:00Z"

	t.Run("with passing storage check", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 25_000)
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
		recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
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
		if rep.Answer != ReadinessAnswerNo {
			t.Fatalf("Answer = %q, want %q", rep.Answer, ReadinessAnswerNo)
		}
		wantReason := "office: storage checked; recovery not yet checked"
		if rep.Line != wantReason {
			t.Fatalf("Line = %q, want %q", rep.Line, wantReason)
		}
		if len(rep.Machines) != 1 {
			t.Fatalf("len(Machines) = %d, want 1", len(rep.Machines))
		}
		m := rep.Machines[0]
		if m.Green || !m.Sealed || m.State != MachineStateStorageOnly || m.Reason != wantReason {
			t.Fatalf("got green=%v sealed=%v state=%q reason=%q, want green=false sealed=true state=%q reason=%q",
				m.Green, m.Sealed, m.State, m.Reason, MachineStateStorageOnly, wantReason)
		}
	})

	t.Run("without storage check", func(t *testing.T) {
		root := t.TempDir()
		h := makeReadinessSnapshot(t, root, "host", "office", ts, chunkfmt.PathFormatSealed, 25_000)
		recordCheckAt(t, root, now.Add(-2*time.Hour), CheckRecord{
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
		wantReason := "office: recovery not yet checked"
		if rep.Answer != ReadinessAnswerNo || rep.Line != wantReason {
			t.Fatalf("got answer=%q line=%q, want no / %q", rep.Answer, rep.Line, wantReason)
		}
		m := rep.Machines[0]
		if m.Green || !m.Sealed || m.State != MachineStateStorageOnly || m.Reason != wantReason {
			t.Fatalf("got green=%v sealed=%v state=%q reason=%q, want green=false sealed=true state=%q reason=%q",
				m.Green, m.Sealed, m.State, m.Reason, MachineStateStorageOnly, wantReason)
		}
	})
}

func ptrInt64(v int64) *int64 { return &v }
