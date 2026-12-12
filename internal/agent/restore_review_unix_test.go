//go:build !windows

package agent

import (
	"os"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"

	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The link-count check never waits on a FIFO that took a file's name after
// the restore looked: it opens without blocking and treats anything but a
// regular file as unsafe to write into.
func TestLinkCountCheckDoesNotBlockOnAFIFO(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	root := openTestRoot(t, dir)
	res := &RestoreResult{groups: map[string][]string{"f": {"g"}}}
	type answer struct {
		unsafe bool
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		u, err := res.inPlaceUnsafe(root, "f", "f", nil)
		done <- answer{u, err}
	}()
	select {
	case a := <-done:
		if a.err != nil || !a.unsafe {
			t.Fatalf("a FIFO was not treated as unsafe to write into: %v %v", a.unsafe, a.err)
		}
	case <-time.After(3 * time.Second):
		// Let the blocked open go, so the test process can finish.
		if w, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Fatal("the link-count check blocked on a FIFO")
	}
}

// On a drive whose file IDs change on rename, a file whose saved mode has no
// owner read keeps owner read until its contents are checked, then loses it.
// That last change goes on the file that passed the check, never on whatever
// holds the name by then.
func TestFinalModeGoesOnTheCheckedFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "secret")
	saved := afterCheck
	t.Cleanup(func() { afterCheck = saved })
	afterCheck = func() {
		os.Remove(out)
		if err := os.WriteFile(out, []byte("theirs"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res := &RestoreResult{idsByDir: map[string]bool{".": false}} // IDs change on rename: check by contents
	me := &metaEntry{Path: "secret", Kind: kindFile, Mode: u32(0o200)}
	writeRestoredFileFrom(openTestRoot(t, dir), "secret", nil, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, me, metaPolicy{perms: true}, false, res)
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("the file that took the name had its mode changed to %v", fi.Mode().Perm())
	}
}
