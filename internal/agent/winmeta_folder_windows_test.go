//go:build windows

package agent

import (
	"errors"
	"golang.org/x/sys/windows"

	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestWindowsRefuseReplacedFolder(t *testing.T) {
	for _, kind := range []string{"junction", "folder"} {
		t.Run(kind, func(t *testing.T) {
			e := savedFolder(t, "docs")
			s := winBackup(t, map[string]string{"trigger": "data"}, []metaEntry{e}, machineID())
			cfg := newRestoreTest(t, s)
			cfg.MasterKey = signedManifest(t, s.manifest)
			dest := t.TempDir()
			p := filepath.Join(dest, e.Path)
			target := filepath.Join(dest, "target")
			if err := os.Mkdir(target, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(target, "keep"), []byte("safe"), 0600); err != nil {
				t.Fatal(err)
			}
			before := sddl(t, target)
			swapped := false
			withHooks(t, nil, func() {
				// Checked by its parts, not by SDDL text, which names some
				// accounts by an alias (the built-in Administrator is "LA").
				if err := ownerfile.Check(p); err != nil {
					t.Errorf("new folder was not private: %v", err)
				}
				if err := os.Rename(p, p+"-old"); err != nil {
					t.Fatal(err)
				}
				if kind == "junction" {
					if out, err := exec.Command("cmd", "/c", "mklink", "/J", p, target).CombinedOutput(); err != nil {
						t.Fatalf("junction: %v %s", err, out)
					}
				} else {
					if err := os.Rename(target, p); err != nil {
						t.Fatal(err)
					}
					target = p
				}
				swapped = true
			})
			_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
			if !swapped || err == nil || !strings.Contains(err.Error(), e.Path) {
				t.Fatalf("swap=%v restore=%v", swapped, err)
			}
			if sddl(t, target) != before || fileAttrs(t, target)&faHidden != 0 {
				t.Error("replacement metadata changed")
			}
			if b, err := os.ReadFile(filepath.Join(target, "keep")); err != nil || string(b) != "safe" {
				t.Fatalf("contents %q %v", b, err)
			}
		})
	}
}

func TestWindowsExistingFolderKeepsItsDescriptor(t *testing.T) {
	parent := savedFolder(t, "docs")
	child := savedFolder(t, "docs/new")
	s := winBackup(t, nil, []metaEntry{parent, child}, machineID())
	dest := t.TempDir()
	p := filepath.Join(dest, "docs")
	if err := os.Mkdir(p, 0755); err != nil {
		t.Fatal(err)
	}
	setProtectedACL(t, p, "(A;;FA;;;"+curUserSID(t)+")")
	before, attrs, ct := sddl(t, p), fileAttrs(t, p), creationTime(t, p)
	res, _ := restoreWin(t, s, signedManifest(t, s.manifest), dest, true, false)
	if sddl(t, p) != before || fileAttrs(t, p) != attrs || !creationTime(t, p).Equal(ct) {
		t.Error("existing folder changed")
	}
	if res.WinPerms != 1 || sddl(t, filepath.Join(p, "new")) != sddl2(t, child.SD) {
		t.Error("only the new folder should receive its saved descriptor")
	}
}

func TestWindowsProbeBeforeCreatingFolders(t *testing.T) {
	saved := ownerOnlyCheck
	t.Cleanup(func() { ownerOnlyCheck = saved })
	ownerOnlyCheck = func(windows.Handle, string) error { return errors.New("drive dropped the list") }
	for _, kind := range []string{kindDir, kindFile} {
		e := savedFolder(t, "parent/item")
		e.Kind = kind
		var files map[string]string
		if kind == kindFile {
			files = map[string]string{e.Path: "data"}
		}
		s := winBackup(t, files, []metaEntry{e}, machineID())
		cfg := newRestoreTest(t, s)
		cfg.MasterKey = signedManifest(t, s.manifest)
		dest := t.TempDir()
		_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
		if !errors.Is(err, errCannotKeepList) || !strings.Contains(err.Error(), "-ignore-acls") {
			t.Fatalf("%s: %v", kind, err)
		}
		if items, err := os.ReadDir(dest); err != nil || len(items) != 0 {
			t.Fatalf("%s: left behind %v %v", kind, items, err)
		}
		cfg.IgnoreACLs = true
		if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
			t.Fatal(err)
		}
		if creationTime(t, filepath.Join(dest, e.Path)).UnixNano() != e.CT {
			t.Error("ignoring access lists lost creation time")
		}
	}
}
