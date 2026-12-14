package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func makeCheckSnapshot(t *testing.T, storeRoot, bType, bID, bTime string, pathFormat int) string {
	t.Helper()
	snapDir := filepath.Join(storeRoot, bType, bID, bTime)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{
		BackupType: bType,
		BackupID:   bID,
		BackupTime: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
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

func validCheckRecord(hash string) CheckRecord {
	claimed := time.Date(2026, 4, 1, 12, 30, 0, 0, time.UTC)
	return CheckRecord{
		Datastore:      "main",
		BackupType:     "host",
		BackupID:       "laptop",
		BackupTime:     "2026-04-01T12:00:00Z",
		ManifestSHA256: hash,
		Kind:           CheckKindRecovery,
		Reporter:       "laptop",
		ClaimedAt:      &claimed,
		FilesChecked:   10,
		FilesTotal:     10,
		BytesChecked:   4096,
		DurationMS:     250,
		Outcome:        CheckOutcomeAllCameBack,
		Summary:        "all 10 files restored and matched",
		KeyUsed:        "password",
	}
}

func TestRecordAndListChecks(t *testing.T) {
	storeRoot := t.TempDir()
	hash := makeCheckSnapshot(t, storeRoot, "host", "laptop", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	t0 := time.Date(2026, 4, 1, 13, 0, 0, 0, time.UTC)
	checksNow = func() time.Time { return t0 }
	t.Cleanup(func() { checksNow = time.Now })

	// Caller-supplied ReceivedAt must be overwritten by the server clock.
	rec := validCheckRecord(hash)
	rec.ReceivedAt = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := RecordCheck(storeRoot, rec); err != nil {
		t.Fatalf("RecordCheck: %v", err)
	}

	// File permissions must be 0600.
	fi, err := os.Stat(filepath.Join(storeRoot, checksFile))
	if err != nil {
		t.Fatalf("stat checks file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("checks file mode = %o, want 0600", perm)
	}

	// Must not bump the datastore change counter (same as verified.go).
	genBefore := ChangeGeneration(storeRoot)
	t1 := t0.Add(time.Minute)
	checksNow = func() time.Time { return t1 }
	rec2 := validCheckRecord(hash)
	rec2.Kind = CheckKindStorage
	rec2.Reporter = "server"
	rec2.KeyUsed = ""
	if err := RecordCheck(storeRoot, rec2); err != nil {
		t.Fatalf("second RecordCheck: %v", err)
	}
	if ChangeGeneration(storeRoot) != genBefore {
		t.Fatal("RecordCheck bumped ChangeGeneration; verified.go does not")
	}

	// ListChecks returns newest first.
	list, err := ListChecks(storeRoot, "host", "laptop")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d records, want 2", len(list))
	}
	if !list[0].ReceivedAt.Equal(t1) || list[0].Reporter != "server" {
		t.Fatalf("first record = %+v, want t1 server", list[0])
	}
	if !list[1].ReceivedAt.Equal(t0) || list[1].Reporter != "laptop" {
		t.Fatalf("second record = %+v, want t0 laptop", list[1])
	}

	// ListAllChecks includes checks across different backups, newest first.
	hash2 := makeCheckSnapshot(t, storeRoot, "vm", "100", "2026-04-02T12:00:00Z", 0)
	t2 := t1.Add(time.Minute)
	checksNow = func() time.Time { return t2 }
	rec3 := validCheckRecord(hash2)
	rec3.BackupType = "vm"
	rec3.BackupID = "100"
	rec3.BackupTime = "2026-04-02T12:00:00Z"
	rec3.Reporter = "server"
	rec3.Kind = CheckKindStorage
	rec3.KeyUsed = "recovery_key"
	if err := RecordCheck(storeRoot, rec3); err != nil {
		t.Fatalf("third RecordCheck: %v", err)
	}

	all, err := ListAllChecks(storeRoot)
	if err != nil {
		t.Fatalf("ListAllChecks: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d records, want 3", len(all))
	}
	if !all[0].ReceivedAt.Equal(t2) || all[0].BackupID != "100" {
		t.Fatalf("newest record = %+v, want vm/100 at t2", all[0])
	}

	// ListChecks filters to the requested group only.
	vmOnly, err := ListChecks(storeRoot, "vm", "100")
	if err != nil {
		t.Fatalf("ListChecks(vm/100): %v", err)
	}
	if len(vmOnly) != 1 || vmOnly[0].BackupID != "100" {
		t.Fatalf("vmOnly = %+v, want single vm/100 record", vmOnly)
	}
}

func TestRecordCheck_Validation(t *testing.T) {
	storeRoot := t.TempDir()
	hash := makeCheckSnapshot(t, storeRoot, "host", "laptop", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	cases := []struct {
		name    string
		mutate  func(*CheckRecord)
		wantErr error
	}{
		{
			name:    "unknown kind",
			mutate:  func(r *CheckRecord) { r.Kind = "quick" },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "empty kind",
			mutate:  func(r *CheckRecord) { r.Kind = "" },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "unknown outcome",
			mutate:  func(r *CheckRecord) { r.Outcome = "mostly_ok" },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "empty reporter",
			mutate:  func(r *CheckRecord) { r.Reporter = "   " },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "negative files_checked",
			mutate:  func(r *CheckRecord) { r.FilesChecked = -1 },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "negative files_total",
			mutate:  func(r *CheckRecord) { r.FilesTotal = -1; r.FilesChecked = 0 },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "files_checked exceeds files_total",
			mutate:  func(r *CheckRecord) { r.FilesChecked = 11; r.FilesTotal = 10 },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "negative bytes_checked",
			mutate:  func(r *CheckRecord) { r.BytesChecked = -1 },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "negative duration_ms",
			mutate:  func(r *CheckRecord) { r.DurationMS = -1 },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "negative failed_count",
			mutate:  func(r *CheckRecord) { r.FailedCount = -1 },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "negative left_off_count",
			mutate:  func(r *CheckRecord) { r.LeftOffCount = -1 },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "invalid key_used",
			mutate:  func(r *CheckRecord) { r.KeyUsed = "my-secret-passphrase" },
			wantErr: ErrInvalidCheck,
		},
		{
			name:    "missing backup",
			mutate:  func(r *CheckRecord) { r.BackupTime = "2099-01-01T00:00:00Z" },
			wantErr: ErrBackupNotFound,
		},
		{
			name:    "wrong manifest hash",
			mutate:  func(r *CheckRecord) { r.ManifestSHA256 = strings.Repeat("0", 64) },
			wantErr: ErrManifestMismatch,
		},
		{
			name:    "path traversal in backup_id",
			mutate:  func(r *CheckRecord) { r.BackupID = ".." },
			wantErr: ErrInvalidCheck,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := validCheckRecord(hash)
			tc.mutate(&rec)
			err := RecordCheck(storeRoot, rec)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("RecordCheck error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestRecordCheck_SealedBackupRefusesFailedPaths(t *testing.T) {
	storeRoot := t.TempDir()
	// Hand-made sealed manifest: path_format == 3.
	hash := makeCheckSnapshot(t, storeRoot, "host", "sealed-box", "2026-04-01T12:00:00Z", 3)

	rec := validCheckRecord(hash)
	rec.BackupID = "sealed-box"
	rec.Reporter = "sealed-box"
	rec.Outcome = CheckOutcomeFailed
	rec.FailedCount = 1
	rec.FailedPaths = []string{"/etc/secret.conf"}

	err := RecordCheck(storeRoot, rec)
	if !errors.Is(err, ErrInvalidCheck) {
		t.Fatalf("sealed backup with failed_paths: err = %v, want ErrInvalidCheck", err)
	}

	// Same sealed backup without failed_paths is allowed.
	rec.FailedPaths = nil
	if err := RecordCheck(storeRoot, rec); err != nil {
		t.Fatalf("sealed backup without failed_paths: unexpected error: %v", err)
	}
}

func TestRecordCheck_KeepsNewestTenAndDropsDeletedBackups(t *testing.T) {
	storeRoot := t.TempDir()
	hash := makeCheckSnapshot(t, storeRoot, "host", "laptop", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	hashGone := makeCheckSnapshot(t, storeRoot, "host", "old-box", "2026-03-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	checksNow = func() time.Time { return base }
	t.Cleanup(func() { checksNow = time.Now })

	goneRec := validCheckRecord(hashGone)
	goneRec.BackupID = "old-box"
	goneRec.BackupTime = "2026-03-01T12:00:00Z"
	goneRec.Reporter = "old-box"
	if err := RecordCheck(storeRoot, goneRec); err != nil {
		t.Fatalf("record gone backup: %v", err)
	}

	// Remove the old backup from disk.
	if err := os.RemoveAll(filepath.Join(storeRoot, "host", "old-box", "2026-03-01T12:00:00Z")); err != nil {
		t.Fatal(err)
	}

	// Record 13 checks for the live backup with advancing timestamps.
	for i := 0; i < 13; i++ {
		ts := base.Add(time.Duration(i+1) * time.Minute)
		checksNow = func() time.Time { return ts }
		rec := validCheckRecord(hash)
		rec.Summary = fmt.Sprintf("check #%d", i)
		if err := RecordCheck(storeRoot, rec); err != nil {
			t.Fatalf("record #%d: %v", i, err)
		}
	}

	got, err := ListChecks(storeRoot, "host", "laptop")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(got) != 10 {
		t.Fatalf("got %d checks, want 10", len(got))
	}
	if got[0].Summary != "check #12" || got[9].Summary != "check #3" {
		t.Fatalf("expected newest 10 (#12..#3), got first=%q last=%q", got[0].Summary, got[9].Summary)
	}

	// Deleted backup's records were dropped from disk and are absent from ListAllChecks.
	all, err := ListAllChecks(storeRoot)
	if err != nil {
		t.Fatalf("ListAllChecks: %v", err)
	}
	if len(all) != 10 {
		t.Fatalf("ListAllChecks got %d, want 10 (deleted backup should be dropped)", len(all))
	}
	var fd checksFileData
	raw, err := os.ReadFile(filepath.Join(storeRoot, checksFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fd); err != nil {
		t.Fatal(err)
	}
	if _, exists := fd.Records["host/old-box/2026-03-01T12:00:00Z"]; exists {
		t.Fatal("deleted backup key still present in .ebs-checks.json")
	}
}

func TestRecordCheck_CapsFailedPathsAndSummary(t *testing.T) {
	storeRoot := t.TempDir()
	hash := makeCheckSnapshot(t, storeRoot, "host", "laptop", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	paths := make([]string, 250)
	for i := range paths {
		paths[i] = fmt.Sprintf("/data/file-%03d.bin", i)
	}
	rec := validCheckRecord(hash)
	rec.Outcome = CheckOutcomeFailed
	rec.FailedCount = 250
	rec.FailedPaths = paths
	rec.Summary = "line one\nline two\r\n" + strings.Repeat("x", 1000)

	if err := RecordCheck(storeRoot, rec); err != nil {
		t.Fatalf("RecordCheck: %v", err)
	}
	got, err := ListChecks(storeRoot, "host", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	if len(got[0].FailedPaths) != MaxFailedPaths {
		t.Fatalf("len(FailedPaths) = %d, want %d", len(got[0].FailedPaths), MaxFailedPaths)
	}
	if strings.ContainsAny(got[0].Summary, "\r\n") {
		t.Fatalf("summary contains newline: %q", got[0].Summary)
	}
	if len(got[0].Summary) > maxSummaryLen {
		t.Fatalf("len(Summary) = %d, want <= %d", len(got[0].Summary), maxSummaryLen)
	}
}

func TestChecks_SurvivesCorruptFile(t *testing.T) {
	storeRoot := t.TempDir()
	hash := makeCheckSnapshot(t, storeRoot, "host", "laptop", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	// Write garbage to .ebs-checks.json.
	path := filepath.Join(storeRoot, checksFile)
	if err := os.WriteFile(path, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}

	// ListAllChecks must treat corrupt file as empty and rewrite it cleanly.
	got, err := ListAllChecks(storeRoot)
	if err != nil {
		t.Fatalf("ListAllChecks on corrupt file: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected 0 records, got %d", len(got))
	}
	// File should now parse cleanly.
	var fd checksFileData
	if err := readJSON(path, &fd); err != nil {
		t.Fatalf("corrupt file was not rewritten cleanly: %v", err)
	}

	// Corrupt again and verify RecordCheck recovers and stores the new record.
	if err := os.WriteFile(path, []byte("<<<corrupt>>>"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := validCheckRecord(hash)
	if err := RecordCheck(storeRoot, rec); err != nil {
		t.Fatalf("RecordCheck on corrupt file: %v", err)
	}
	got, err = ListAllChecks(storeRoot)
	if err != nil {
		t.Fatalf("ListAllChecks after recovery: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 record after recovery, got %d", len(got))
	}
}

func TestChecks_EmptyStoreAndClaimedAtNotUsedForOrdering(t *testing.T) {
	storeRoot := t.TempDir()

	// Empty datastore returns non-nil empty slice without creating a file.
	got, err := ListAllChecks(storeRoot)
	if err != nil {
		t.Fatalf("ListAllChecks empty: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("got = %#v, want empty non-nil slice", got)
	}
	if _, err := os.Stat(filepath.Join(storeRoot, checksFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no checks file created on empty read, stat err = %v", err)
	}

	hash := makeCheckSnapshot(t, storeRoot, "host", "laptop", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	t0 := time.Date(2026, 4, 1, 13, 0, 0, 0, time.UTC)
	checksNow = func() time.Time { return t0 }
	t.Cleanup(func() { checksNow = time.Now })

	// First record has a far-future ClaimedAt.
	futureClaim := t0.Add(365 * 24 * time.Hour)
	r1 := validCheckRecord(hash)
	r1.Outcome = CheckOutcomeLeftOff
	r1.LeftOffCount = 2
	r1.KeyUsed = ""
	r1.ClaimedAt = &futureClaim
	r1.Summary = "first received"
	if err := RecordCheck(storeRoot, r1); err != nil {
		t.Fatalf("record r1: %v", err)
	}

	// Second record arrives later on the server clock with an older ClaimedAt.
	t1 := t0.Add(5 * time.Minute)
	checksNow = func() time.Time { return t1 }
	pastClaim := t0.Add(-365 * 24 * time.Hour)
	r2 := validCheckRecord(hash)
	r2.Outcome = CheckOutcomeCouldNotCheck
	r2.KeyUsed = "recovery_key"
	r2.ClaimedAt = &pastClaim
	r2.Summary = "second received"
	if err := RecordCheck(storeRoot, r2); err != nil {
		t.Fatalf("record r2: %v", err)
	}

	list, err := ListChecks(storeRoot, "host", "laptop")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d records, want 2", len(list))
	}
	if list[0].Summary != "second received" || !list[0].ReceivedAt.Equal(t1) {
		t.Fatalf("ordering used ClaimedAt instead of ReceivedAt: first=%+v", list[0])
	}
	if list[0].ClaimedAt == nil || !list[0].ClaimedAt.Equal(pastClaim) {
		t.Fatalf("ClaimedAt not preserved: %+v", list[0].ClaimedAt)
	}
}
