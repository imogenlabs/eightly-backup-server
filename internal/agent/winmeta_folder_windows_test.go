//go:build windows

package agent

import (
	"testing"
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
