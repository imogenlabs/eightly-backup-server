package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCreate_RejectsMalformedBackupID is the EBS-112 regression: a backup_id
// containing path separators or traversal must be rejected, and no directory may
// be created outside the datastore root.
func TestCreate_RejectsMalformedBackupID(t *testing.T) {
	sm, dir := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	root, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("abs: %v", err)
	}

	malicious := []string{
		"../../../../etc/cron.d/evil",
		"..",
		".",
		"../escape",
		"a/../../b",
		"foo/bar",
		`foo\bar`,
		"with space",
		"/abs/path",
		"héllo", // non-ASCII outside the allowed set
		"semi;colon",
	}

	for _, id := range malicious {
		t.Run(id, func(t *testing.T) {
			s, err := sm.Create("teststore", "vm", id, bt)
			if err == nil {
				t.Fatalf("EBS-112 REGRESSION: malformed backup_id %q was accepted (snapDir=%q)", id, s.SnapDir)
			}
			// No session may have been registered.
			if sm.ActiveCount() != 0 {
				t.Fatalf("rejected backup_id %q still left %d active session(s)", id, sm.ActiveCount())
			}
		})
	}

	// Belt-and-suspenders: nothing escaped the datastore root on disk. Walk the
	// parent of root and confirm no stray dir was created above it by traversal.
	parent := filepath.Dir(root)
	if entries, err := os.ReadDir(parent); err == nil {
		for _, e := range entries {
			full := filepath.Join(parent, e.Name())
			if full != root && strings.Contains(e.Name(), "evil") {
				t.Fatalf("EBS-112 REGRESSION: traversal created %q outside the datastore root", full)
			}
		}
	}
}

// TestCreate_ConfinesSnapDirWithinRoot asserts that a successful Create only ever
// produces a snapshot dir inside the datastore root (EBS-112 confinement).
func TestCreate_ConfinesSnapDirWithinRoot(t *testing.T) {
	sm, dir := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	root, _ := filepath.Abs(dir)
	s, err := sm.Create("teststore", "vm", "valid-id_123.tar", bt)
	if err != nil {
		t.Fatalf("Create with valid id failed: %v", err)
	}
	snap, _ := filepath.Abs(s.SnapDir)
	if !strings.HasPrefix(filepath.Clean(snap), filepath.Clean(root)+string(os.PathSeparator)) {
		t.Fatalf("snapDir %q escaped datastore root %q", snap, root)
	}
	if _, err := os.Stat(s.SnapDir); err != nil {
		t.Fatalf("snapDir not created: %v", err)
	}
}

// TestCreate_EnforcesGlobalCap is the EBS-115 regression: Create past the
// configured global cap is rejected with ErrTooManySessions (HTTP 429-mappable).
func TestCreate_EnforcesGlobalCap(t *testing.T) {
	sm, _ := testSessionManager(t)
	sm.SetLimits(3, 0) // global cap 3, per-user unlimited
	bt := time.Now().UTC()

	for i := 0; i < 3; i++ {
		if _, err := sm.Create("teststore", "vm", "id"+itoa(i), bt); err != nil {
			t.Fatalf("Create %d under cap failed: %v", i, err)
		}
	}
	_, err := sm.Create("teststore", "vm", "over-the-cap", bt)
	if err == nil {
		t.Fatal("EBS-115 REGRESSION: Create past the global cap was accepted")
	}
	if !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("expected ErrTooManySessions, got %v", err)
	}
	if sm.ActiveCount() != 3 {
		t.Fatalf("active count drifted past cap: got %d, want 3", sm.ActiveCount())
	}
}

// TestCreate_EnforcesPerUserCap is the EBS-115 per-user regression: one owner
// cannot exceed the per-user cap even when the global cap has room.
func TestCreate_EnforcesPerUserCap(t *testing.T) {
	sm, _ := testSessionManager(t)
	sm.SetLimits(100, 2) // plenty global, per-user cap 2
	bt := time.Now().UTC()

	for i := 0; i < 2; i++ {
		if _, err := sm.CreateForOwner("teststore", "vm", "alice"+itoa(i), bt, "alice"); err != nil {
			t.Fatalf("alice Create %d failed: %v", i, err)
		}
	}
	// Third for alice is rejected.
	if _, err := sm.CreateForOwner("teststore", "vm", "alice-over", bt, "alice"); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("EBS-115 REGRESSION: per-user cap not enforced for alice, err=%v", err)
	}
	// A different user is unaffected (global has room).
	if _, err := sm.CreateForOwner("teststore", "vm", "bob0", bt, "bob"); err != nil {
		t.Fatalf("bob blocked by alice's per-user cap: %v", err)
	}
}

// itoa avoids importing strconv for a one-liner.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
