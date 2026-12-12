//go:build !windows

package agent

import (
	"os"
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
