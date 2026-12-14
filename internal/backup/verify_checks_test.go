package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyRecordsStorageCheckPassed(t *testing.T) {
	dir, cs := setupVerifyStore(t)

	chunk := []byte("valid-storage-check-chunk")
	dig := hexDigest(chunk)
	if _, err := cs.PutChunk(dig, chunk); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}
	fidx := indexBytes(t, []string{dig}, ".fidx")
	createSnapshot(t, dir, "host", "box1", "2026-05-01T12:00:00Z",
		map[string][]byte{"file.fidx": fidx}, 1)

	manifestBytes, err := os.ReadFile(filepath.Join(dir, "host", "box1", "2026-05-01T12:00:00Z", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	wantHash := hexDigest(manifestBytes)

	res, err := RunVerifyWithSessions(dir, nil, nil, VerifyOptions{Full: true, Datastore: "main"}, nil)
	if err != nil {
		t.Fatalf("RunVerifyWithSessions: %v", err)
	}
	if res.SnapshotsChecked != 1 || len(res.Errors) != 0 {
		t.Fatalf("unexpected verify result: %+v", res)
	}

	checks, err := ListChecks(dir, "host", "box1")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("got %d check records, want 1", len(checks))
	}
	got := checks[0]
	if got.Kind != CheckKindStorage || got.Reporter != "server" || got.Outcome != CheckOutcomeAllCameBack {
		t.Fatalf("record = %+v, want storage/server/all_came_back", got)
	}
	if got.Datastore != "main" || got.BackupType != "host" || got.BackupID != "box1" || got.BackupTime != "2026-05-01T12:00:00Z" {
		t.Fatalf("record identity = %+v", got)
	}
	if got.ManifestSHA256 != wantHash {
		t.Fatalf("manifest_sha256 = %q, want %q", got.ManifestSHA256, wantHash)
	}
	if got.FailedCount != 0 {
		t.Fatalf("failed_count = %d, want 0", got.FailedCount)
	}
}

func TestVerifyRecordsStorageCheckFailed(t *testing.T) {
	dir, _ := setupVerifyStore(t)

	missing := hexDigest([]byte("never-stored"))
	fidx := indexBytes(t, []string{missing}, ".fidx")
	createSnapshot(t, dir, "host", "box2", "2026-05-01T13:00:00Z",
		map[string][]byte{"file.fidx": fidx}, 1)

	res, err := RunVerify(dir)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}
	if res.SnapshotsChecked != 1 || res.ChunksMissing != 1 {
		t.Fatalf("unexpected verify result: %+v", res)
	}

	checks, err := ListChecks(dir, "host", "box2")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("got %d check records, want 1", len(checks))
	}
	got := checks[0]
	if got.Kind != CheckKindStorage || got.Reporter != "server" || got.Outcome != CheckOutcomeFailed {
		t.Fatalf("record = %+v, want storage/server/failed", got)
	}
	if got.FailedCount == 0 {
		t.Fatalf("failed_count = 0, want > 0")
	}
}

func TestVerifySkippedAlreadyVerifiedWritesNoNewCheck(t *testing.T) {
	dir, cs := setupVerifyStore(t)

	chunk := []byte("skip-check-chunk")
	dig := hexDigest(chunk)
	if _, err := cs.PutChunk(dig, chunk); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}
	fidx := indexBytes(t, []string{dig}, ".fidx")
	createSnapshot(t, dir, "host", "box3", "2026-05-01T14:00:00Z",
		map[string][]byte{"file.fidx": fidx}, 1)

	opts := VerifyOptions{ReverifyAfter: 30 * 24 * time.Hour, Datastore: "main"}
	res1, err := RunVerifyWithSessions(dir, nil, nil, opts, nil)
	if err != nil || res1.SnapshotsChecked != 1 {
		t.Fatalf("first verify: %+v %v", res1, err)
	}
	firstChecks, err := ListChecks(dir, "host", "box3")
	if err != nil || len(firstChecks) != 1 {
		t.Fatalf("after first verify: %d %v", len(firstChecks), err)
	}

	// Whole-run skip must write nothing new.
	res2, err := RunVerifyWithSessions(dir, nil, nil, opts, nil)
	if err != nil || !res2.SkippedWhole || res2.SnapshotsAlreadyVerified != 1 {
		t.Fatalf("second verify: %+v %v", res2, err)
	}
	secondChecks, err := ListChecks(dir, "host", "box3")
	if err != nil || len(secondChecks) != 1 {
		t.Fatalf("after whole-run skip: got %d checks, want 1", len(secondChecks))
	}

	// Per-snapshot skip (after MarkChanged forces scanning index.json) must
	// also write nothing new.
	MarkChanged(dir)
	res3, err := RunVerifyWithSessions(dir, nil, nil, opts, nil)
	if err != nil || res3.SkippedWhole || res3.SnapshotsAlreadyVerified != 1 || res3.SnapshotsChecked != 0 {
		t.Fatalf("third verify: %+v %v", res3, err)
	}
	thirdChecks, err := ListChecks(dir, "host", "box3")
	if err != nil || len(thirdChecks) != 1 {
		t.Fatalf("after per-snapshot skip: got %d checks, want 1", len(thirdChecks))
	}

	// If the previously verified backup loses an index file, verify detects
	// the failure and records a failed storage check.
	if err := os.Remove(filepath.Join(dir, "host", "box3", "2026-05-01T14:00:00Z", "file.fidx")); err != nil {
		t.Fatal(err)
	}
	MarkChanged(dir)
	res4, err := RunVerifyWithSessions(dir, nil, nil, opts, nil)
	if err != nil || res4.SnapshotsChecked != 1 || len(res4.Errors) == 0 {
		t.Fatalf("fourth verify: %+v %v", res4, err)
	}
	fourthChecks, err := ListChecks(dir, "host", "box3")
	if err != nil || len(fourthChecks) != 2 {
		t.Fatalf("after index failure: got %d checks, want 2", len(fourthChecks))
	}
	if fourthChecks[0].Outcome != CheckOutcomeFailed || fourthChecks[0].Kind != CheckKindStorage {
		t.Fatalf("newest check = %+v, want failed storage check", fourthChecks[0])
	}
}
