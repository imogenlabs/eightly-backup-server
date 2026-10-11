package backup

import (
	"os"
	"strings"
	"testing"
)

// EOS-2704: a delete the server cannot do used to be counted as "kept", so the
// box saw removed=0 and the run looked clean while copies piled up.
func TestPruneReportsARefusedDeleteAsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can delete anything; the refusal cannot be provoked")
	}
	snaps := []string{"2026-05-01T10:00:00Z", "2026-05-02T10:00:00Z", "2026-05-03T10:00:00Z"}
	dir := setupPruneDir(t, "host", "app", snaps)
	group := dir + "/host/app"
	if err := os.Chmod(group, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(group, 0o755) })

	res, err := RunPrune(dir, "host", "app", RetentionPolicy{KeepLast: 1}, false)
	if err == nil {
		t.Fatal("a refused delete returned no error")
	}
	for _, want := range []string{"2026-05-01T10:00:00Z", "2026-05-02T10:00:00Z", "permission denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
	if res == nil {
		t.Fatal("no result returned beside the error")
	}
	if len(res.Errors) != 2 {
		t.Errorf("Errors: got %d, want 2", len(res.Errors))
	}
	if res.Kept != 1 {
		t.Errorf("Kept: got %d, want 1 (a refused delete is not a kept copy)", res.Kept)
	}
	if res.Removed != 0 {
		t.Errorf("Removed: got %d, want 0", res.Removed)
	}
}
