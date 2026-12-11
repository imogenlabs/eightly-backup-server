//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Reading a file back never waits on a FIFO put at its name.
func TestHashFileDoesNotWaitOnAFifo(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "f"), 0o600); err != nil {
		t.Skip(err)
	}
	root := openTestRoot(t, dir)
	done := make(chan bool, 1)
	go func() { _, ok := hashFile(root, "f"); done <- ok }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("a FIFO was read as a file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hashFile is waiting on a FIFO")
	}
}

// A file whose saved mode lets its owner only write (0200) cannot be read
// back, and is not mistaken for a replaced file.
func TestUnreadableRestoredFileIsNotReportedAsReplaced(t *testing.T) {
	if isRoot() {
		t.Skip("root can read it")
	}
	dir := existing(t)
	withHooks(t, func(a, b os.FileInfo) bool { return false }, nil)
	root := openTestRoot(t, dir)
	me := &metaEntry{Path: "f", Kind: kindFile, Mode: u32(0o200)}
	if _, err := writeRestoredFile(root, "f", oneAbc, abc, me, metaPolicy{perms: true}, true, &RestoreResult{}); err != nil {
		t.Fatalf("err = %v", err)
	}
	if m := mode(t, filepath.Join(dir, "f")); m.Perm() != 0o200 {
		t.Fatalf("mode %v, want 0200", m)
	}
}

// On a drive checked by contents, a different unreadable file of the same size
// and mode put at the name after publishing is refused: the content check is
// not given up for a file whose saved mode removes owner read.
func TestUnreadableSwapIsRefused(t *testing.T) {
	if isRoot() {
		t.Skip("root can read anything")
	}
	dir := existing(t)
	withHooks(t, func(a, b os.FileInfo) bool { return false }, func() {
		p := filepath.Join(dir, "other")
		os.WriteFile(p, []byte("xyz"), 0o200) // same size, same saved mode
		os.Rename(p, filepath.Join(dir, "f"))
	})
	root := openTestRoot(t, dir)
	me := &metaEntry{Path: "f", Kind: kindFile, Mode: u32(0o200)}
	_, err := writeRestoredFile(root, "f", oneAbc, abc, me, metaPolicy{perms: true}, true, &RestoreResult{})
	if err == nil || !strings.Contains(err.Error(), "replaced by something else") {
		t.Fatalf("err = %v", err)
	}
}
