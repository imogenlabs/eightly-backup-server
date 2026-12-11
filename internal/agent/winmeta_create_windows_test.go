//go:build windows

package agent

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
