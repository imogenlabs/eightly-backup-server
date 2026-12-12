//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A name of a file that has other names (hard links), restored on its own
// with -overwrite while no saved access list goes on it, would become a new
// file with its folder's access, which can be wider than the file it
// replaces. The restore refuses instead, and the file is left as it was.
func TestSplittingALinkedFileNeverWidensItsAccess(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "two")
	if err := os.WriteFile(old, []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(old, filepath.Join(dir, "other")); err != nil {
		t.Skip("hard links not available:", err)
	}
	setProtectedACL(t, old, "(A;;FA;;;"+curUserSID(t)+")")
	before := sddl(t, old)
	fi, err := os.Lstat(old)
	if err != nil {
		t.Fatal(err)
	}
	res := &RestoreResult{followerOf: map[string]string{"two": "one"}}
	_, err = writeRestoredFileFrom(openTestRoot(t, dir), "two", fi, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, true, res)
	if err == nil {
		t.Fatal("a linked file was replaced by one with its folder's access")
	}
	if got := sddl(t, old); got != before {
		t.Fatalf("access list changed: %s, was %s", got, before)
	}
	if b, _ := os.ReadFile(old); string(b) != "theirs" {
		t.Fatalf("contents changed: %q", b)
	}
}
