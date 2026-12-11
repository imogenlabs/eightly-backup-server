//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func roFile(t *testing.T, dir, name string) (string, os.FileInfo) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, fi
}

// Review: read-only is judged from the file's attributes now, not from what
// the restore saw at the start.
func TestClearReadOnlyUsesTheLiveAttribute(t *testing.T) {
	dir := t.TempDir()
	p, before := roFile(t, dir, "f")
	setAttrs(t, p, windows.FILE_ATTRIBUTE_READONLY) // set after `before` was taken
	t.Cleanup(func() { clearAttrs(p) })
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	if _, err := clearReadOnly(root, "f", before); err != nil {
		t.Fatal(err)
	}
	if fileAttrs(t, p)&faReadOnly != 0 {
		t.Fatal("read-only was not cleared")
	}
}

// Review: a file with other names is not changed from here: the others would
// change too.
func TestClearReadOnlyRefusesAFileWithOtherNames(t *testing.T) {
	dir := t.TempDir()
	p, before := roFile(t, dir, "f")
	other := filepath.Join(dir, "g")
	if err := os.Link(p, other); err != nil {
		t.Skip("no hard links here:", err)
	}
	setAttrs(t, p, windows.FILE_ATTRIBUTE_READONLY)
	t.Cleanup(func() { clearAttrs(p) })
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	if _, err := clearReadOnly(root, "f", before); err == nil {
		t.Fatal("cleared read-only on a file that has another name")
	}
	if fileAttrs(t, other)&faReadOnly == 0 {
		t.Fatal("the other name lost read-only")
	}
}

// Review: when the replacement fails, read-only goes back on.
func TestClearReadOnlyCanBePutBack(t *testing.T) {
	dir := t.TempDir()
	p, before := roFile(t, dir, "f")
	setAttrs(t, p, windows.FILE_ATTRIBUTE_READONLY)
	t.Cleanup(func() { clearAttrs(p) })
	fi, _ := os.Lstat(p)
	before = fi
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	undo, err := clearReadOnly(root, "f", before)
	if err != nil {
		t.Fatal(err)
	}
	if fileAttrs(t, p)&faReadOnly != 0 {
		t.Fatal("not cleared")
	}
	undo(true)
	if fileAttrs(t, p)&faReadOnly == 0 {
		t.Fatal("read-only was not put back")
	}
}

// Review: a link is never followed to clear its target.
func TestClearReadOnlyNeverFollowsALink(t *testing.T) {
	dir := t.TempDir()
	target, _ := roFile(t, dir, "target")
	setAttrs(t, target, windows.FILE_ATTRIBUTE_READONLY)
	t.Cleanup(func() { clearAttrs(target) })
	link := filepath.Join(dir, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Skip("cannot make a symbolic link here:", err)
	}
	before, _ := os.Lstat(link)
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	if _, err := clearReadOnly(root, "link", before); err != nil {
		t.Logf("refused: %v", err)
	}
	if fileAttrs(t, target)&faReadOnly == 0 {
		t.Fatal("the link's target lost read-only")
	}
}
