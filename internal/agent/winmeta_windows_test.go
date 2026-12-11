//go:build windows

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const testSDDL = "O:BUG:BUD:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;WD)"

// winBackup serves a backup of the given files whose metadata carries the
// given entries and machine identity.
func winBackup(t *testing.T, files map[string]string, entries []metaEntry, machine string) *restoreServer {
	t.Helper()
	s := metaBackup{files: files}.server(t)
	parts, err := encodeMetaWith(metaHeader{OS: "windows", Machine: machine}, entries)
	if err != nil {
		t.Fatal(err)
	}
	for i, part := range parts {
		sum := sha256.Sum256(part)
		s.didx[metaPartName(i)] = part
		s.manifest.Files = append(s.manifest.Files, chunkfmt.ManifestFile{Filename: metaPartName(i), CSum: hex.EncodeToString(sum[:])})
	}
	return s
}

func setCreationTime(t *testing.T, path string, ct time.Time) {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.FILE_WRITE_ATTRIBUTES, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	ft := windows.NsecToFiletime(ct.UnixNano())
	if err := windows.SetFileTime(h, &ft, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func creationTime(t *testing.T, path string) time.Time {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		t.Fatal(err)
	}
	return time.Unix(0, info.CreationTime.Nanoseconds()).UTC()
}

func fileAttrs(t *testing.T, path string) uint32 {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		t.Fatal(err)
	}
	return maskFA(a)
}

// sddl is the owner, group and access list of path as text.
func sddl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func sdBytes(t *testing.T, sddlText string) []byte {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddlText)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())...)
}

// sourceFile makes a file with a custom owner, protected access list,
// hidden, system and read-only attributes and an old creation time, and
// returns the entry a backup reads from it.
func sourceFile(t *testing.T) metaEntry {
	t.Helper()
	if !isRoot() {
		t.Skip("setting a custom owner needs an administrator prompt")
	}
	if err := winEnableRestorePrivilege(); err != nil {
		t.Skip("cannot enable the right to set owners:", err)
	}
	p := filepath.Join(t.TempDir(), "src.txt")
	if err := os.WriteFile(p, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	w, err := openWinFile(f, &metaEntry{Kind: kindFile, SD: []byte{1}}, metaPolicy{winAttrs: true, winSD: true})
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.applySD(sdBytes(t, testSDDL)); err != nil {
		t.Fatal(err)
	}
	w.close()
	setCreationTime(t, p, time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC))
	ptr, _ := windows.UTF16PtrFromString(p)
	if err := windows.SetFileAttributes(ptr, windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM|windows.FILE_ATTRIBUTE_READONLY); err != nil {
		t.Fatal(err)
	}
	f, err = os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	e := metaEntry{Path: "docs/src.txt", Kind: kindFile, MTime: time.Date(2005, 6, 7, 8, 9, 10, 0, time.UTC).UnixNano()}
	rec := &metaRecorder{}
	captureWin(f, &e, rec)
	if rec.unreadWin != 0 || len(e.SD) == 0 || e.FA == nil || e.CT == 0 {
		t.Fatalf("capture: unread=%d entry=%+v", rec.unreadWin, e)
	}
	if *e.FA != faHidden|faSystem|faReadOnly|faArchive && *e.FA != faHidden|faSystem|faReadOnly {
		t.Fatalf("captured attributes %#x", *e.FA)
	}
	t.Cleanup(func() { // let the temp folder be removed
		windows.SetFileAttributes(ptr, windows.FILE_ATTRIBUTE_NORMAL)
	})
	return e
}

func restoreWin(t *testing.T, s *restoreServer, key []byte, dest string, overwrite, ignorePerms bool) (*RestoreResult, string) {
	t.Helper()
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = key
	cfg.Overwrite = overwrite
	cfg.IgnorePermissions = ignorePerms
	var log []string
	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, func(m string) { log = append(log, strings.TrimSpace(m)) })
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, strings.Join(log, "\n"))
	}
	return res, strings.Join(log, "\n")
}

func clearAttrs(path string) {
	p, _ := windows.UTF16PtrFromString(path)
	windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_NORMAL)
}

// AC1: restored elevated, with the key, on the same machine: owner, access
// list, attributes and creation time match the source.
func TestWindowsRestoreBringsBackOwnerAclAttributesAndCreationTime(t *testing.T) {
	e := sourceFile(t)
	s := winBackup(t, map[string]string{e.Path: "data"}, []metaEntry{{Path: "docs", Kind: kindDir, MTime: e.MTime}, e}, machineID())
	key := signedManifest(t, s.manifest)
	dest := t.TempDir()
	res, log := restoreWin(t, s, key, dest, false, false)
	got := filepath.Join(dest, "docs", "src.txt")
	t.Cleanup(func() { clearAttrs(got) })
	if res.WinPerms != 1 || res.WinAttrs != 1 || res.WinWithheld != 0 {
		t.Fatalf("result %+v\n%s", res, log)
	}
	if g, w := sddl(t, got), sddl2(t, e.SD); g != w {
		t.Errorf("owner and access list\n got %s\nwant %s", g, w)
	}
	if g := fileAttrs(t, got); g != *e.FA {
		t.Errorf("attributes %#x, want %#x", g, *e.FA)
	}
	if g := creationTime(t, got); g.UnixNano() != e.CT {
		t.Errorf("creation time %v, want %v", g, time.Unix(0, e.CT).UTC())
	}
	if fi, _ := os.Stat(got); fi == nil || fi.ModTime().UnixNano() != e.MTime {
		t.Errorf("modified time %v", fi)
	}
}

// sddl2 is a stored descriptor as text.
func sddl2(t *testing.T, b []byte) string {
	t.Helper()
	sd := (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&append([]byte(nil), b...)[0]))
	return sd.String()
}

// AC2: without the key, owner and access list are left off, attributes and
// times are applied, and the agent says what it left off.
func TestWindowsRestoreWithoutTheKeyLeavesOffOwnersAndAccessLists(t *testing.T) {
	e := sourceFile(t)
	s := winBackup(t, map[string]string{e.Path: "data"}, []metaEntry{{Path: "docs", Kind: kindDir}, e}, machineID())
	dest := t.TempDir()
	res, log := restoreWin(t, s, nil, dest, false, false)
	got := filepath.Join(dest, "docs", "src.txt")
	t.Cleanup(func() { clearAttrs(got) })
	if res.WinPerms != 0 || res.WinAttrs != 1 || res.WinWithheld != 1 {
		t.Fatalf("result %+v\n%s", res, log)
	}
	if sddl(t, got) == sddl2(t, e.SD) {
		t.Error("the owner and access list came back without the key")
	}
	if fileAttrs(t, got) != *e.FA || creationTime(t, got).UnixNano() != e.CT {
		t.Error("attributes and creation time must come back without the key")
	}
	if !strings.Contains(log, "not restored for 1 file") || !strings.Contains(log, "-keyfile") {
		t.Errorf("the agent did not say what it left off:\n%s", log)
	}
	if b, err := os.ReadFile(got); err != nil || string(b) != "data" {
		t.Errorf("the restored file is not readable: %v", err)
	}
}

// AC8: a backup from another machine: owner and access list left off, said so,
// and the file is readable by the person restoring.
func TestWindowsRestoreFromAnotherMachineLeavesOffOwnersAndAccessLists(t *testing.T) {
	e := sourceFile(t)
	s := winBackup(t, map[string]string{e.Path: "data"}, []metaEntry{{Path: "docs", Kind: kindDir}, e}, "S-1-5-21-111-222-333")
	key := signedManifest(t, s.manifest)
	dest := t.TempDir()
	res, log := restoreWin(t, s, key, dest, false, false)
	got := filepath.Join(dest, "docs", "src.txt")
	t.Cleanup(func() { clearAttrs(got) })
	if res.WinPerms != 0 || res.WinWithheld != 1 || res.WinAttrs != 1 {
		t.Fatalf("result %+v\n%s", res, log)
	}
	if !strings.Contains(log, "another machine") {
		t.Errorf("the agent did not say why:\n%s", log)
	}
	if b, err := os.ReadFile(got); err != nil || string(b) != "data" {
		t.Errorf("not readable by the person restoring: %v", err)
	}
	if sddl(t, got) == sddl2(t, e.SD) {
		t.Error("an access list from another machine was applied")
	}
}

// AC5: a backup made before these fields restores as it always did.
func TestWindowsRestoreOfABackupWithoutWindowsFields(t *testing.T) {
	s := winBackup(t, map[string]string{"a/b.txt": "x"}, []metaEntry{{Path: "a", Kind: kindDir}, {Path: "a/b.txt", Kind: kindFile, MTime: oldTime.UnixNano()}}, "")
	dest := t.TempDir()
	res, _ := restoreWin(t, s, signedManifest(t, s.manifest), dest, false, false)
	if res.WinAttrs != 0 || res.WinPerms != 0 || res.Files != 1 {
		t.Fatalf("result %+v", res)
	}
	if fi, err := os.Stat(filepath.Join(dest, "a", "b.txt")); err != nil || !fi.ModTime().Equal(oldTime) {
		t.Fatalf("file: %v %v", fi, err)
	}
}

// -ignore-permissions leaves every Windows field off.
func TestWindowsRestoreIgnorePermissions(t *testing.T) {
	e := sourceFile(t)
	s := winBackup(t, map[string]string{e.Path: "data"}, []metaEntry{{Path: "docs", Kind: kindDir}, e}, machineID())
	dest := t.TempDir()
	res, _ := restoreWin(t, s, signedManifest(t, s.manifest), dest, false, true)
	got := filepath.Join(dest, "docs", "src.txt")
	if res.WinAttrs != 0 || res.WinPerms != 0 || fileAttrs(t, got)&faReadOnly != 0 {
		t.Fatalf("result %+v attrs %#x", res, fileAttrs(t, got))
	}
}

// AC6: -overwrite onto an existing restore replaces the files, read-only and
// hidden ones included, they carry the backed-up fields, and nothing outside
// the restore folder changes.
func TestWindowsOverwriteReplacesAReadOnlyFileAndKeepsTheFields(t *testing.T) {
	e := sourceFile(t)
	s := winBackup(t, map[string]string{e.Path: "new data"}, []metaEntry{{Path: "docs", Kind: kindDir}, e}, machineID())
	key := signedManifest(t, s.manifest)
	outer := t.TempDir()
	outside := filepath.Join(outer, "outside.txt")
	if err := os.WriteFile(outside, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(outer, "restore")
	for i := 0; i < 2; i++ { // the second run replaces what the first made (read-only, hidden, system)
		restoreWin(t, s, key, dest, i == 1, false)
	}
	got := filepath.Join(dest, "docs", "src.txt")
	t.Cleanup(func() { clearAttrs(got) })
	if b, _ := os.ReadFile(got); string(b) != "new data" {
		t.Fatalf("contents %q", b)
	}
	if fileAttrs(t, got) != *e.FA || sddl(t, got) != sddl2(t, e.SD) || creationTime(t, got).UnixNano() != e.CT {
		t.Error("the replaced file lost the backed-up fields")
	}
	if b, _ := os.ReadFile(outside); string(b) != "untouched" {
		t.Error("something outside the restore folder changed")
	}
	entries, _ := os.ReadDir(filepath.Join(dest, "docs"))
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), ".ebs-restore-") {
			t.Errorf("temporary file left behind: %s", en.Name())
		}
	}
}

// AC7: a file whose attributes or access list cannot be read is counted, and
// the backup carries on.
func TestWindowsBackupCountsWhatItCannotRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Close() // every read through the handle now fails
	rec := &metaRecorder{}
	e := metaEntry{Path: "f", Kind: kindFile}
	captureWin(f, &e, rec)
	if rec.unreadWin != 1 || e.SD != nil || e.FA != nil || e.CT != 0 {
		t.Fatalf("unread=%d entry=%+v", rec.unreadWin, e)
	}
}

// The handle for the new fields is made from the open file, so a restored
// file's rights cannot be set through a name that now points elsewhere.
func TestWindowsFieldsAreSetThroughTheHandleNotTheName(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	f, err := root.OpenFile("a", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fa := uint32(faHidden)
	e := &metaEntry{Path: "a", Kind: kindFile, FA: &fa}
	w, err := openWinFile(f, e, metaPolicy{winAttrs: true})
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	// Move the file away and put another at its name before the attributes go on.
	f.Close()
	if err := os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.finish(e, metaPolicy{winAttrs: true}, &RestoreResult{}); err != nil {
		t.Fatal(err)
	}
	if fileAttrs(t, filepath.Join(dir, "a"))&faHidden != 0 {
		t.Fatal("the attribute went onto whatever the name pointed at later")
	}
	if fileAttrs(t, filepath.Join(dir, "moved"))&faHidden == 0 {
		t.Fatal("the attribute did not go onto the file the handle is open on")
	}
	t.Cleanup(func() { clearAttrs(filepath.Join(dir, "moved")) })
}

// Inherited entries come back as they were: a file that inherits its access
// list from its folder keeps those entries (marked inherited) when restored.
func TestWindowsRestoreKeepsInheritedAccessListEntries(t *testing.T) {
	if !isRoot() {
		t.Skip("setting a custom owner needs an administrator prompt")
	}
	p := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(p, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	e := metaEntry{Path: "docs/plain.txt", Kind: kindFile}
	captureWin(f, &e, &metaRecorder{})
	f.Close()
	if !strings.Contains(sddl2(t, e.SD), ";ID;") && !strings.Contains(sddl2(t, e.SD), "ID;") {
		t.Skip("the temporary folder gives this file no inherited entries: " + sddl2(t, e.SD))
	}
	s := winBackup(t, map[string]string{e.Path: "data"}, []metaEntry{{Path: "docs", Kind: kindDir}, e}, machineID())
	dest := t.TempDir()
	restoreWin(t, s, signedManifest(t, s.manifest), dest, false, false)
	got := filepath.Join(dest, "docs", "plain.txt")
	if g, w := sddl(t, got), sddl2(t, e.SD); g != w {
		t.Errorf("inherited entries did not come back\n got %s\nwant %s", g, w)
	}
}

func curUserSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// setProtectedACL gives path a protected access list from SDDL entries.
func setProtectedACL(t *testing.T, path, entries string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:P" + entries)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func setAttrs(t *testing.T, path string, a uint32) {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	if err := windows.SetFileAttributes(p, a); err != nil {
		t.Fatal(err)
	}
}

// Review: with -overwrite and no descriptor to apply, the file already there
// keeps its own owner and access list (it is written in place), while the
// attributes and creation time still come back.
func TestWindowsOverwriteWithoutADescriptorKeepsTheExistingAccessList(t *testing.T) {
	fa := uint32(faHidden)
	e := metaEntry{Path: "docs/a.txt", Kind: kindFile, FA: &fa, CT: time.Date(2003, 3, 3, 3, 3, 3, 0, time.UTC).UnixNano(), SD: tinySDWithOwner(t)}
	s := winBackup(t, map[string]string{e.Path: "new"}, []metaEntry{{Path: "docs", Kind: kindDir}, e}, machineID())
	dest := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dest, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := filepath.Join(dest, "docs", "a.txt")
	if err := os.WriteFile(got, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	setProtectedACL(t, got, "(A;;FA;;;"+curUserSID(t)+")(A;;FA;;;SY)")
	t.Cleanup(func() { clearAttrs(got) })
	want := sddl(t, got)
	res, log := restoreWin(t, s, nil, dest, true, false) // no key: no descriptor is applied
	if b, _ := os.ReadFile(got); string(b) != "new" {
		t.Fatalf("contents %q\n%s", b, log)
	}
	if g := sddl(t, got); g != want {
		t.Errorf("the existing access list was replaced\n got %s\nwant %s", g, want)
	}
	if fileAttrs(t, got)&faHidden == 0 || creationTime(t, got).UnixNano() != e.CT {
		t.Errorf("attributes %#x, creation %v", fileAttrs(t, got), creationTime(t, got))
	}
	if res.WinWithheld != 1 {
		t.Errorf("withheld %d, want 1", res.WinWithheld)
	}
}

// tinySDWithOwner is a real descriptor from this machine, so the entry has one
// to leave off.
func tinySDWithOwner(t *testing.T) []byte {
	t.Helper()
	return sdBytes(t, "O:BAG:BAD:P(A;;FA;;;BA)")
}

// Review: -ignore-permissions leaves the descriptor off, and says so in the count.
func TestWindowsIgnorePermissionsCountsTheLeftOffDescriptor(t *testing.T) {
	fa := uint32(faHidden)
	e := metaEntry{Path: "a.txt", Kind: kindFile, FA: &fa, SD: tinySDWithOwner(t)}
	s := winBackup(t, map[string]string{e.Path: "x"}, []metaEntry{e}, machineID())
	res, _ := restoreWin(t, s, signedManifest(t, s.manifest), t.TempDir(), false, true)
	if res.WinWithheld != 1 {
		t.Fatalf("withheld %d, want 1", res.WinWithheld)
	}
}

// Review: after -overwrite replaces a file, its creation time is the saved
// one, not the replaced file's (NTFS can carry a removed name's creation time
// onto a new file at that name).
func TestWindowsOverwriteGivesTheSavedCreationTime(t *testing.T) {
	saved := time.Date(2003, 3, 3, 3, 3, 3, 0, time.UTC)
	fa := uint32(0)
	e := metaEntry{Path: "a.txt", Kind: kindFile, FA: &fa, CT: saved.UnixNano(), SD: tinySDWithOwner(t)}
	s := winBackup(t, map[string]string{e.Path: "new"}, []metaEntry{e}, machineID())
	dest := t.TempDir()
	got := filepath.Join(dest, "a.txt")
	if err := os.WriteFile(got, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	setCreationTime(t, got, time.Date(1999, 9, 9, 9, 9, 9, 0, time.UTC))
	if !isRoot() {
		t.Skip("the saved descriptor needs an administrator prompt to apply")
	}
	restoreWin(t, s, signedManifest(t, s.manifest), dest, true, false)
	if g := creationTime(t, got); g.UnixNano() != saved.UnixNano() {
		t.Fatalf("creation time %v, want %v", g, saved)
	}
}
