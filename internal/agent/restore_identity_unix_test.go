//go:build !windows

package agent

import (
	"path/filepath"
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
