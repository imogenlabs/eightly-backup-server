//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsBackupKeepsFolderFields(t *testing.T) {
	dir := t.TempDir()
	setProtectedACL(t, dir, "(A;;FA;;;"+curUserSID(t)+")")
	setAttrs(t, dir, faHidden)
	setCreationTime(t, dir, oldTime)
	rec := &metaRecorder{}
	if _, _, err := walkTree(dir, "docs/", rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.entries) != 1 || rec.unreadWin != 0 {
		t.Fatalf("entries=%d unread=%d", len(rec.entries), rec.unreadWin)
	}
	e := rec.entries[0]
	if e.Kind != kindDir || len(e.SD) == 0 || sddl2(t, e.SD) != sddl(t, dir) ||
		e.FA == nil || *e.FA != fileAttrs(t, dir) || *e.FA&faHidden == 0 || e.CT != oldTime.UnixNano() {
		t.Fatalf("folder fields lost: %+v", e)
	}
}

func savedFolder(t *testing.T, name string) metaEntry {
	t.Helper()
	if !isRoot() || machineID() == "" {
		t.Skip("restoring the saved owner needs an administrator prompt and machine identity")
	}
	return metaEntry{Path: name, Kind: kindDir, SD: sdBytes(t, testSDDL), FA: u32(faHidden | faNoIndex), CT: oldTime.UnixNano(), MTime: oldTime.Add(time.Hour).UnixNano()}
}

func TestWindowsRestoreFolderFields(t *testing.T) {
	e := savedFolder(t, "docs")
	s := winBackup(t, map[string]string{"docs/a": "data"}, []metaEntry{e}, machineID())
	dest := t.TempDir()
	restoreWin(t, s, signedManifest(t, s.manifest), dest, false, false)
	p := filepath.Join(dest, e.Path)
	if got, want := sddl(t, p), sddl2(t, e.SD); got != want {
		t.Errorf("owner, group and access list: got %s, want %s", got, want)
	}
	if got := fileAttrs(t, p); got != *e.FA {
		t.Errorf("attributes %#x, want %#x", got, *e.FA)
	}
	if got := creationTime(t, p); got.UnixNano() != e.CT {
		t.Errorf("creation time %v", got)
	}
	if fi, err := os.Stat(p); err != nil || fi.ModTime().UnixNano() != e.MTime {
		t.Errorf("modified time after restoring children: %v %v", fi, err)
	}
}
