package backup

import (
	"path/filepath"
	"testing"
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

	// The oldest snapshot is the one still uploading.
	activeDir := filepath.Join(dir, "vm", "100", "2026-05-01T10:00:00Z")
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
	// active + newest kept, middle removed.
	if result.Removed != 1 {
		t.Errorf("Removed: got %d, want 1", result.Removed)
	}
	if result.Kept != 2 {
		t.Errorf("Kept: got %d, want 2 (active + newest)", result.Kept)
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
