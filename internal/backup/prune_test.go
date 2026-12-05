package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupPruneDir(t *testing.T, backupType, backupID string, timestamps []string) string {
	t.Helper()
	dir := t.TempDir()
	groupPath := filepath.Join(dir, backupType, backupID)
	for _, ts := range timestamps {
		snapDir := filepath.Join(groupPath, ts)
		if err := os.MkdirAll(snapDir, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", ts, err)
		}
		// write a marker file so we can verify deletion
		os.WriteFile(filepath.Join(snapDir, "marker.txt"), []byte(ts), 0644)
		// A finished backup carries a manifest; retention ignores folders without one.
		os.WriteFile(filepath.Join(snapDir, "index.json"), []byte("{}"), 0644)
	}
	return dir
}

func snapshotExists(dir, backupType, backupID, ts string) bool {
	_, err := os.Stat(filepath.Join(dir, backupType, backupID, ts))
	return err == nil
}

func TestRunPrune_KeepLast2(t *testing.T) {
	timestamps := []string{
		"2026-05-01T10:00:00Z",
		"2026-05-01T11:00:00Z",
		"2026-05-01T12:00:00Z",
		"2026-05-01T13:00:00Z",
		"2026-05-01T14:00:00Z",
	}
	dir := setupPruneDir(t, "vm", "100", timestamps)

	policy := RetentionPolicy{KeepLast: 2}
	result, err := RunPrune(dir, "vm", "100", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}

	if result.Kept != 2 {
		t.Errorf("Kept: got %d, want 2", result.Kept)
	}
	if result.Removed != 3 {
		t.Errorf("Removed: got %d, want 3", result.Removed)
	}

	// newest 2 should survive
	if !snapshotExists(dir, "vm", "100", "2026-05-01T14:00:00Z") {
		t.Error("newest snapshot was removed")
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-01T13:00:00Z") {
		t.Error("second newest snapshot was removed")
	}

	// older 3 should be gone
	for _, ts := range []string{"2026-05-01T10:00:00Z", "2026-05-01T11:00:00Z", "2026-05-01T12:00:00Z"} {
		if snapshotExists(dir, "vm", "100", ts) {
			t.Errorf("old snapshot %s should have been removed", ts)
		}
	}
}

func TestRunPrune_KeepDaily3(t *testing.T) {
	timestamps := []string{
		"2026-05-01T10:00:00Z",
		"2026-05-01T14:00:00Z",
		"2026-05-02T10:00:00Z",
		"2026-05-02T14:00:00Z",
		"2026-05-03T10:00:00Z",
		"2026-05-04T10:00:00Z",
		"2026-05-05T10:00:00Z",
	}
	dir := setupPruneDir(t, "vm", "100", timestamps)

	policy := RetentionPolicy{KeepDaily: 3}
	result, err := RunPrune(dir, "vm", "100", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}

	// keep_daily=3 keeps one per day for the 3 most recent days.
	// Sorted newest first: May 5, May 4, May 3, May 2 (2x), May 1 (2x).
	// 3 daily buckets: May 5, May 4, May 3. Keeps the first (most recent) per day.
	if result.Kept != 3 {
		t.Errorf("Kept: got %d, want 3", result.Kept)
	}
	if result.Removed != 4 {
		t.Errorf("Removed: got %d, want 4", result.Removed)
	}

	// most recent from each of the 3 newest days should survive
	if !snapshotExists(dir, "vm", "100", "2026-05-05T10:00:00Z") {
		t.Error("May 5 snapshot should be kept")
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-04T10:00:00Z") {
		t.Error("May 4 snapshot should be kept")
	}
	if !snapshotExists(dir, "vm", "100", "2026-05-03T10:00:00Z") {
		t.Error("May 3 snapshot should be kept")
	}
}

func TestRunPrune_AllZeroKeepsEverything(t *testing.T) {
	timestamps := []string{
		"2026-05-01T10:00:00Z",
		"2026-05-02T10:00:00Z",
		"2026-05-03T10:00:00Z",
	}
	dir := setupPruneDir(t, "ct", "200", timestamps)

	policy := RetentionPolicy{} // all zeros
	result, err := RunPrune(dir, "ct", "200", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}

	if result.Kept != 3 {
		t.Errorf("Kept: got %d, want 3", result.Kept)
	}
	if result.Removed != 0 {
		t.Errorf("Removed: got %d, want 0", result.Removed)
	}

	for _, ts := range timestamps {
		if !snapshotExists(dir, "ct", "200", ts) {
			t.Errorf("snapshot %s was removed with all-zero policy", ts)
		}
	}
}

func TestRunPrune_KeepLast1(t *testing.T) {
	timestamps := []string{
		"2026-05-01T10:00:00Z",
		"2026-05-02T10:00:00Z",
	}
	dir := setupPruneDir(t, "host", "node1", timestamps)

	policy := RetentionPolicy{KeepLast: 1}
	result, err := RunPrune(dir, "host", "node1", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}

	if result.Kept != 1 {
		t.Errorf("Kept: got %d, want 1", result.Kept)
	}
	if result.Removed != 1 {
		t.Errorf("Removed: got %d, want 1", result.Removed)
	}
	if !snapshotExists(dir, "host", "node1", "2026-05-02T10:00:00Z") {
		t.Error("newest snapshot was removed")
	}
	if snapshotExists(dir, "host", "node1", "2026-05-01T10:00:00Z") {
		t.Error("oldest snapshot was not removed")
	}
}

func TestRunPrune_CombinedPolicy(t *testing.T) {
	// keep_last=1 + keep_daily=2 should keep more than either alone
	timestamps := []string{
		"2026-05-01T10:00:00Z",
		"2026-05-02T10:00:00Z",
		"2026-05-03T10:00:00Z",
		"2026-05-04T10:00:00Z",
		"2026-05-05T10:00:00Z",
	}
	dir := setupPruneDir(t, "vm", "100", timestamps)

	policy := RetentionPolicy{KeepLast: 1, KeepDaily: 2}
	result, err := RunPrune(dir, "vm", "100", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}

	// keep_last=1 keeps the newest (May 5).
	// keep_daily=2 then keeps the first unkept per day for 2 more days: May 4, May 3.
	// Total kept = 3.
	if result.Kept != 3 {
		t.Errorf("Kept: got %d, want 3", result.Kept)
	}
	if result.Removed != 2 {
		t.Errorf("Removed: got %d, want 2", result.Removed)
	}
}

func TestRunPrune_EmptyGroup(t *testing.T) {
	dir := t.TempDir()
	groupPath := filepath.Join(dir, "vm", "999")
	os.MkdirAll(groupPath, 0755)

	policy := RetentionPolicy{KeepLast: 1}
	result, err := RunPrune(dir, "vm", "999", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}
	if result.Kept != 0 || result.Removed != 0 {
		t.Errorf("expected 0/0, got kept=%d removed=%d", result.Kept, result.Removed)
	}
}

func TestRunPrune_NonexistentGroup(t *testing.T) {
	dir := t.TempDir()
	_, err := RunPrune(dir, "vm", "nonexistent", RetentionPolicy{KeepLast: 1}, false)
	if err == nil {
		t.Fatal("expected error for nonexistent group dir")
	}
}

func TestRunPrune_IgnoresNonTimestampDirs(t *testing.T) {
	dir := t.TempDir()
	groupPath := filepath.Join(dir, "vm", "100")
	os.MkdirAll(filepath.Join(groupPath, "2026-05-01T10:00:00Z"), 0755)
	os.WriteFile(filepath.Join(groupPath, "2026-05-01T10:00:00Z", "index.json"), []byte("{}"), 0644)
	os.MkdirAll(filepath.Join(groupPath, "not-a-timestamp"), 0755)
	os.MkdirAll(filepath.Join(groupPath, "random-dir"), 0755)
	// also create a regular file
	os.WriteFile(filepath.Join(groupPath, "notes.txt"), []byte("hi"), 0644)

	policy := RetentionPolicy{KeepLast: 1}
	result, err := RunPrune(dir, "vm", "100", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}

	// only 1 valid snapshot, keep_last=1 keeps it
	if result.Kept != 1 {
		t.Errorf("Kept: got %d, want 1", result.Kept)
	}
	if result.Removed != 0 {
		t.Errorf("Removed: got %d, want 0", result.Removed)
	}
}

func TestRunPrune_RemovedSnapshotsField(t *testing.T) {
	timestamps := []string{
		"2026-05-01T10:00:00Z",
		"2026-05-02T10:00:00Z",
		"2026-05-03T10:00:00Z",
	}
	dir := setupPruneDir(t, "vm", "100", timestamps)

	policy := RetentionPolicy{KeepLast: 1}
	result, err := RunPrune(dir, "vm", "100", policy, false)
	if err != nil {
		t.Fatalf("RunPrune: %v", err)
	}

	if len(result.RemovedSnapshots) != 2 {
		t.Fatalf("expected 2 removed snapshots, got %d", len(result.RemovedSnapshots))
	}
}

func TestAllZero(t *testing.T) {
	if !allZero(RetentionPolicy{}) {
		t.Error("empty policy should be all-zero")
	}
	if allZero(RetentionPolicy{KeepLast: 1}) {
		t.Error("policy with KeepLast=1 should not be all-zero")
	}
	if allZero(RetentionPolicy{KeepDaily: 1}) {
		t.Error("policy with KeepDaily=1 should not be all-zero")
	}
}

func TestApplyRetention_KeepHourly(t *testing.T) {
	base := time.Date(2026, 5, 5, 14, 0, 0, 0, time.UTC)
	snapshots := []*snapshotEntry{
		{time: base},                        // 14:00
		{time: base.Add(-30 * time.Minute)}, // 13:30
		{time: base.Add(-1 * time.Hour)},    // 13:00
		{time: base.Add(-90 * time.Minute)}, // 12:30
		{time: base.Add(-2 * time.Hour)},    // 12:00
		{time: base.Add(-3 * time.Hour)},    // 11:00
	}

	policy := RetentionPolicy{KeepHourly: 3}
	applyRetention(snapshots, policy)

	// 3 hourly buckets: 14:xx, 13:xx, 12:xx
	// First per bucket: 14:00, 13:30, 12:30
	kept := 0
	for _, s := range snapshots {
		if s.keep {
			kept++
		}
	}
	if kept != 3 {
		t.Errorf("expected 3 kept with KeepHourly=3, got %d", kept)
	}
}
