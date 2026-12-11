//go:build windows

package agent

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"strings"

	"golang.org/x/sys/windows"

	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
)

func openRootParent(t *testing.T, dir string) (*os.Root, *os.File) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	parent, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { parent.Close() })
	return root, parent
}

// Review: the temporary file is owner-only from the instant it exists, before
// anything is written to it.
func TestRestoreTempFileIsOwnerOnlyBeforeAnyWrite(t *testing.T) {
	dir := t.TempDir()
	root, _ := openRootParent(t, dir)
	// Control: the ordinary temporary file inherits the folder's list.
	_, plain, err := createRestoreTemp(root, ".", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	plain.Close()
	name, f, err := createRestoreTempPrivate(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := ownerfile.Check(filepath.Join(dir, name)); err != nil {
		t.Fatalf("not owner-only when it was created: %v", err)
	}
	// Still usable for the restore: written, flushed, its time and a second
	// handle all work.
	if _, err := f.WriteString("data"); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat(); err != nil {
		t.Fatal(err)
	}
	if err := root.Chtimes(name, oldTime, oldTime); err != nil {
		t.Fatalf("the restoring account cannot use its own temporary file: %v", err)
	}
}

// Review: only a single plain name is accepted.
func TestPrivateCreateRefusesNamesThatAreNotOneComponent(t *testing.T) {
	dir := t.TempDir()
	_, parent := openRootParent(t, dir)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".", "..", "sub/x", `sub\x`, `..\x`, "a:b", "C:x"} {
		if f, err := createPrivateFile(parent, name); err == nil {
			f.Close()
			t.Errorf("%q was accepted", name)
		}
	}
	if es, _ := os.ReadDir(filepath.Join(dir, "sub")); len(es) != 0 {
		t.Error("a file was made in a sub folder")
	}
}

// Review: an existing file or junction at the name makes creation fail, and
// nothing is followed.
func TestPrivateCreateNeverFollowsOrReplacesAnExistingName(t *testing.T) {
	dir := t.TempDir()
	_, parent := openRootParent(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := createPrivateFile(parent, "file"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("existing file: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "file")); string(b) != "keep" {
		t.Fatal("the existing file changed")
	}
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, "junction"), target).CombinedOutput(); err != nil {
		t.Skipf("cannot make a junction here: %v %s", err, out)
	}
	if f, err := createPrivateFile(parent, "junction"); err == nil {
		f.Close()
		t.Fatal("created through a junction")
	}
	if es, _ := os.ReadDir(target); len(es) != 0 {
		t.Fatal("something was made inside the junction's target")
	}
	if fi, err := os.Lstat(filepath.Join(dir, "junction")); err != nil || fi.Mode()&os.ModeIrregular == 0 && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir() == false {
		t.Logf("junction state: %v %v", fi, err)
	}
}

// Review: a drive that drops the list given at creation stops the restore
// before any data is written, nothing is left behind, and the error names
// -ignore-acls; with -ignore-acls the same restore goes through.
func TestRestoreStopsWhereTheDriveDropsTheSavedAccessList(t *testing.T) {
	saved := ownerOnlyCheck
	ownerOnlyCheck = func(windows.Handle, string) error { return errors.New("it inherits its folder's access list") }
	t.Cleanup(func() { ownerOnlyCheck = saved })

	e := metaEntry{Path: "docs/a.txt", Kind: kindFile, SD: tinySDWithOwner(t)}
	fa := uint32(0)
	e.FA = &fa
	s := winBackup(t, map[string]string{e.Path: "secret"}, []metaEntry{{Path: "docs", Kind: kindDir}, e}, machineID())
	key := signedManifest(t, s.manifest)
	if !isRoot() {
		t.Skip("the saved descriptor is applied only at an administrator prompt")
	}
	dest := t.TempDir()
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = key
	_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err == nil || !strings.Contains(err.Error(), "-ignore-acls") {
		t.Fatalf("the restore should stop and name -ignore-acls: %v", err)
	}
	es, _ := os.ReadDir(filepath.Join(dest, "docs"))
	if len(es) != 0 {
		t.Fatalf("files left behind: %v", es)
	}
	// -ignore-acls: no list to keep, so no private creation, and it restores.
	cfg.IgnoreACLs = true
	dest2 := t.TempDir()
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest2, nil); err != nil {
		t.Fatalf("with -ignore-acls: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest2, "docs", "a.txt")); string(b) != "secret" {
		t.Fatalf("contents %q", b)
	}
}
