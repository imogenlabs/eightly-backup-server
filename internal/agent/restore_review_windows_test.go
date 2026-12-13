//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A name of a file that has other names (hard links), restored on its own
// with -overwrite while no saved access list goes on it, becomes a new file.
// It is never more open than the file it replaces: it gets that file's own
// access list, not its folder's.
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
	if err != nil {
		t.Fatal(err)
	}
	if got := sddl(t, old); got != before {
		t.Fatalf("the separate file has another access list: %s, the replaced file had %s", got, before)
	}
	if b, _ := os.ReadFile(old); string(b) != "abc" {
		t.Fatalf("contents %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "other")); string(b) != "theirs" {
		t.Fatalf("the other name changed: %q", b)
	}
}

// A file whose saved access list shuts the restoring account out (only
// SYSTEM) still gets its other names linked: the check that the first name is
// the file this restore made reads only its attributes, which the folder
// this restore made lets it read.
func TestRestrictiveSavedListDoesNotStopLinkingTheOtherNames(t *testing.T) {
	if !isRoot() || machineID() == "" {
		t.Skip("restoring the saved owner needs an administrator prompt and machine identity")
	}
	lead := metaEntry{Path: "data/one", Kind: kindFile, SD: sdBytes(t, "O:BAG:SYD:P(A;;FA;;;SY)"), FA: u32(faArchive), CT: oldTime.UnixNano()}
	follow := metaEntry{Path: "data/two", Kind: kindFile, Hard: "data/one", SD: lead.SD, FA: lead.FA, CT: lead.CT}
	s := winBackup(t, map[string]string{"data/one": "same", "data/two": "same"}, []metaEntry{{Path: "data", Kind: kindDir}, lead, follow}, machineID())
	dest := t.TempDir()
	res, log := restoreWin(t, s, signedManifest(t, s.manifest), dest, false, false)
	if res.HardLinks != 1 {
		t.Fatalf("hard links %d, want 1:\n%s", res.HardLinks, log)
	}
	assertOneFile(t, dest, "data/one", "data/two")
}

// The split-off file gets the replaced file's exact access list, not one
// rebuilt from the folder it is in: a hard link can sit in a folder whose
// inherited entries are wider than those the file was created with.
func TestSplitFileDoesNotTakeItsFoldersWiderAccess(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	me := curUserSID(t)
	setProtectedACL(t, a, "(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)")
	setProtectedACL(t, b, "(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;OICI;FR;;;WD)")
	src := filepath.Join(a, "one")
	if err := os.WriteFile(src, []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(b, "two")
	if err := os.Link(src, name); err != nil {
		t.Skip("hard links not available:", err)
	}
	fi, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	res := &RestoreResult{followerOf: map[string]string{"b/two": "a/one"}}
	if _, err := writeRestoredFileFrom(openTestRoot(t, dir), "b/two", fi, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, true, res); err != nil {
		t.Fatal(err)
	}
	if got := sddl(t, name); strings.Contains(got, ";WD)") {
		t.Fatalf("the split-off file gained its folder's access for Everyone: %s", got)
	}
}
