//go:build windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// withheldFolder is a folder saved with its owner and access list, restored
// without the key, so the access list is left off and only the attributes and
// times go back.
func withheldFolder(t *testing.T) (*restoreServer, metaEntry) {
	t.Helper()
	e := metaEntry{Path: "docs", Kind: kindDir, SD: sdBytes(t, testSDDL), FA: u32(faHidden), CT: oldTime.UnixNano()}
	return winBackup(t, map[string]string{"docs/a": "data"}, []metaEntry{e}, machineID()), e
}

// A folder whose saved access list is left off gets the access a new folder
// gets there (inherited from its parent), as a file does: it is not left
// owner-only.
func TestWindowsWithheldFolderListIsNotLeftPrivate(t *testing.T) {
	s, e := withheldFolder(t)
	dest := t.TempDir()
	res, _ := restoreWin(t, s, nil, dest, false, false)
	p := filepath.Join(dest, e.Path)
	if got := sddl(t, p); strings.Contains(got, "D:P") {
		t.Fatalf("a folder whose access list was left off is protected (owner-only): %s", got)
	}
	if res.WinWithheld != 1 {
		t.Errorf("withheld count %d, want 1", res.WinWithheld)
	}
	if got := fileAttrs(t, p); got&faHidden == 0 {
		t.Errorf("attributes %#x lost hidden", got)
	}
}

// The check for a drive that cannot hold access lists only applies when an
// access list will be put back: a restore that puts back only attributes and
// times is not refused.
func TestWindowsDriveCheckOnlyWhenAListGoesBack(t *testing.T) {
	saved := ownerOnlyCheck
	t.Cleanup(func() { ownerOnlyCheck = saved })
	ownerOnlyCheck = func(windows.Handle, string) error { return errors.New("drive dropped the list") }
	s, e := withheldFolder(t)
	dest := t.TempDir()
	cfg := newRestoreTest(t, s)
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		if errors.Is(err, errCannotKeepList) {
			t.Fatalf("refused although no access list goes back: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, e.Path, "a")); err != nil {
		t.Fatalf("not restored: %v", err)
	}
}

// The start-of-restore check is made in the restore folder. If that folder
// does not let this account add a file there (but the subfolder that receives
// the restored file does), the check cannot run; the restore goes on, and
// every item is still checked when it is made.
func TestWindowsDriveCheckThatCannotRunDoesNotStopTheRestore(t *testing.T) {
	e := savedFolder(t, "docs/f")
	e.Kind = kindFile
	s := winBackup(t, map[string]string{"docs/f": "data"}, []metaEntry{e}, machineID())
	dest := t.TempDir()
	docs := filepath.Join(dest, "docs")
	if err := os.Mkdir(docs, 0o755); err != nil {
		t.Fatal(err)
	}
	me := curUserSID(t)
	setProtectedACL(t, docs, "(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)")
	// The restore folder itself: read, list and traverse only (no add file).
	setProtectedACL(t, dest, "(A;;0x1200a9;;;"+me+")(A;;FA;;;SY)")
	t.Cleanup(func() { setProtectedACL(t, dest, "(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)") })
	if _, log := restoreWin(t, s, signedManifest(t, s.manifest), dest, true, false); !strings.Contains(log, "restored docs/f") {
		t.Fatalf("not restored:\n%s", log)
	}
	if b, err := os.ReadFile(filepath.Join(docs, "f")); err != nil || string(b) != "data" {
		t.Fatalf("contents %q %v", b, err)
	}
}

// A restore that leaves Windows owners and access lists off records them as
// left off, by path, so the agent can say it did not bring everything back.
func TestWindowsWithheldListsAreRecordedAsLeftOff(t *testing.T) {
	s, e := withheldFolder(t)
	res, _ := restoreWin(t, s, nil, t.TempDir(), false, false)
	if res.LeftOff[LeftWinSecurity] != 1 || len(res.LeftOffPaths[LeftWinSecurity]) != 1 || res.LeftOffPaths[LeftWinSecurity][0] != e.Path {
		t.Fatalf("left off: %v %v", res.LeftOff, res.LeftOffPaths)
	}
}
