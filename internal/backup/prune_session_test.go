package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRunPruneSafe_SkipsActiveSnapshot is the EBS-107 regression for prune: a
// snapshot directory that belongs to an in-flight session must never be removed
// by a retention sweep, even when the policy would otherwise drop it (it is the
// oldest and KeepLast=1 keeps only the newest).
func TestRunPruneSafe_SkipsActiveSnapshot(t *testing.T) {
	timestamps := []string{
		"2026-05-01T10:00:00Z", // oldest — would be pruned by KeepLast:1
		"2026-05-01T11:00:00Z",
		"2026-05-01T12:00:00Z", // newest — kept by KeepLast:1
	}
	dir := setupPruneDir(t, "vm", "100", timestamps)

	// The oldest snapshot is the one still uploading, so it has no manifest yet.
	activeDir := filepath.Join(dir, "vm", "100", "2026-05-01T10:00:00Z")
	os.Remove(filepath.Join(activeDir, "index.json"))
	active := &fakeActiveSessions{snapDirs: []string{activeDir}}

	policy := RetentionPolicy{KeepLast: 1}
	result, err := RunPruneSafe(dir, "vm", "100", policy, false, active)
	if err != nil {
		t.Fatalf("RunPruneSafe: %v", err)
	}

	// The active (oldest) snapshot must survive.
	if !snapshotExists(dir, "vm", "100", "2026-05-01T10:00:00Z") {
		t.Fatal("EBS-107 REGRESSION: active in-flight snapshot was pruned")
	}
	// The middle one (not active, not kept by policy) should be removed.
	if snapshotExists(dir, "vm", "100", "2026-05-01T11:00:00Z") {
		t.Error("expected non-active middle snapshot to be pruned")
	}
	// The newest is kept by KeepLast.
	if !snapshotExists(dir, "vm", "100", "2026-05-01T12:00:00Z") {
		t.Error("newest snapshot was wrongly removed")
	}
	// The unfinished upload is not counted at all: newest kept, middle removed.
	if result.Removed != 1 {
		t.Errorf("Removed: got %d, want 1", result.Removed)
	}
	if result.Kept != 1 {
		t.Errorf("Kept: got %d, want 1 (the newest finished backup)", result.Kept)
	}
}

// TestRunPruneSafe_NilActiveBehavesLikePlain confirms the safe variant with a
// nil active set prunes exactly as the legacy RunPrune did, so existing
// behaviour is preserved when there is nothing in flight.
func TestRunPruneSafe_NilActiveBehavesLikePlain(t *testing.T) {
	timestamps := []string{
		"2026-05-01T10:00:00Z",
		"2026-05-01T11:00:00Z",
		"2026-05-01T12:00:00Z",
	}
	dir := setupPruneDir(t, "vm", "100", timestamps)

	policy := RetentionPolicy{KeepLast: 1}
	result, err := RunPruneSafe(dir, "vm", "100", policy, false, nil)
	if err != nil {
		t.Fatalf("RunPruneSafe: %v", err)
	}
	if result.Kept != 1 || result.Removed != 2 {
		t.Errorf("nil-active prune: got kept=%d removed=%d, want kept=1 removed=2", result.Kept, result.Removed)
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-01T12:00:00Z") {
		t.Error("newest snapshot was removed")
	}
}

// EBS-201: an upload still in flight must not take a keep slot from a finished
// backup. Finished 10:00 plus uploading 12:00 with KeepLast 1 used to delete 10:00.
func TestRunPruneSafe_UnfinishedUploadDoesNotCountTowardRetention(t *testing.T) {
	dir := setupPruneDir(t, "vm", "100", []string{"2026-05-01T10:00:00Z", "2026-05-01T12:00:00Z"})
	uploading := filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
	os.Remove(filepath.Join(uploading, "index.json"))
	active := &fakeActiveSessions{snapDirs: []string{uploading}}

	result, err := RunPruneSafe(dir, "vm", "100", RetentionPolicy{KeepLast: 1}, false, active)
	if err != nil {
		t.Fatalf("RunPruneSafe: %v", err)
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-01T10:00:00Z") {
		t.Fatal("finished backup was deleted to make room for an unfinished upload")
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-01T12:00:00Z") {
		t.Fatal("the uploading folder was removed")
	}
	if result.Removed != 0 || result.Kept != 1 {
		t.Errorf("got kept=%d removed=%d, want kept=1 removed=0", result.Kept, result.Removed)
	}
}

// A folder with no manifest that no session owns is neither counted nor deleted.
func TestRunPruneSafe_UnownedUnfinishedFolderIsLeftAlone(t *testing.T) {
	dir := setupPruneDir(t, "vm", "100", []string{"2026-05-01T09:00:00Z", "2026-05-01T10:00:00Z", "2026-05-01T11:00:00Z"})
	stray := filepath.Join(dir, "vm", "100", "2026-05-01T11:00:00Z")
	os.Remove(filepath.Join(stray, "index.json"))

	result, err := RunPruneSafe(dir, "vm", "100", RetentionPolicy{KeepLast: 1}, false, nil)
	if err != nil {
		t.Fatalf("RunPruneSafe: %v", err)
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-01T11:00:00Z") {
		t.Error("a folder without index.json was deleted by retention")
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-01T10:00:00Z") {
		t.Error("newest finished backup should have taken the keep slot")
	}
	if snapshotExists(dir, "vm", "100", "2026-05-01T09:00:00Z") {
		t.Error("older finished backup should have been pruned")
	}
	if result.Kept != 1 || result.Removed != 1 {
		t.Errorf("got kept=%d removed=%d, want 1 and 1", result.Kept, result.Removed)
	}
}

// An unfinished folder is only cleaned up once nothing owns it and nothing has
// touched it for a day; it never counts toward retention either way.
func abandonedSetup(t *testing.T, age time.Duration) (dir, unfinished string) {
	t.Helper()
	dir = setupPruneDir(t, "vm", "100", []string{"2026-05-01T10:00:00Z", "2026-05-01T12:00:00Z"})
	unfinished = filepath.Join(dir, "vm", "100", "2026-05-01T12:00:00Z")
	os.Remove(filepath.Join(unfinished, "index.json"))
	old := time.Now().Add(-age)
	filepath.WalkDir(unfinished, func(p string, _ os.DirEntry, _ error) error {
		os.Chtimes(p, old, old)
		return nil
	})
	return dir, unfinished
}

func TestRunPruneSafe_RemovesAbandonedUnownedUpload(t *testing.T) {
	dir, unfinished := abandonedSetup(t, 25*time.Hour)
	result, err := RunPruneSafe(dir, "vm", "100", RetentionPolicy{KeepLast: 1}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unfinished); !os.IsNotExist(err) {
		t.Fatal("25-hour-old unowned unfinished folder was not removed")
	}
	if len(result.RemovedAbandoned) != 1 || result.RemovedAbandoned[0] != "2026-05-01T12:00:00Z" {
		t.Errorf("RemovedAbandoned = %v", result.RemovedAbandoned)
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-01T10:00:00Z") || result.Kept != 1 || result.Removed != 0 {
		t.Errorf("finished backup retention changed: kept=%d removed=%d", result.Kept, result.Removed)
	}
}

func TestRunPruneSafe_KeepsRecentUnownedUpload(t *testing.T) {
	dir, unfinished := abandonedSetup(t, time.Hour)
	result, err := RunPruneSafe(dir, "vm", "100", RetentionPolicy{KeepLast: 1}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unfinished); err != nil {
		t.Fatal("1-hour-old unfinished folder was removed")
	}
	if len(result.RemovedAbandoned) != 0 {
		t.Errorf("RemovedAbandoned = %v", result.RemovedAbandoned)
	}
}

func TestRunPruneSafe_KeepsOwnedOldUpload(t *testing.T) {
	dir, unfinished := abandonedSetup(t, 25*time.Hour)
	active := &fakeActiveSessions{snapDirs: []string{unfinished}}
	result, err := RunPruneSafe(dir, "vm", "100", RetentionPolicy{KeepLast: 1}, false, active)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unfinished); err != nil {
		t.Fatal("a folder owned by a live session was removed")
	}
	if len(result.RemovedAbandoned) != 0 {
		t.Errorf("RemovedAbandoned = %v", result.RemovedAbandoned)
	}
}

func TestRunPruneSafe_AbandonedUsesInjectedClockAndDryRun(t *testing.T) {
	dir, unfinished := abandonedSetup(t, time.Hour)
	pruneNow = func() time.Time { return time.Now().Add(48 * time.Hour) }
	t.Cleanup(func() { pruneNow = time.Now })
	result, err := RunPruneSafe(dir, "vm", "100", RetentionPolicy{KeepLast: 1}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.RemovedAbandoned) != 1 {
		t.Errorf("dry run should report the abandoned folder, got %v", result.RemovedAbandoned)
	}
	if _, err := os.Stat(unfinished); err != nil {
		t.Fatal("dry run deleted the folder")
	}
}
