//go:build !windows

package ownerfile

import (
	"fmt"
	"os"
)

// Restrict makes f readable and writable by its owner only (mode 0600).
func Restrict(f *os.File) error {
	return f.Chmod(0o600)
}

// Check returns nil when the file at path is mode 0600, and an error saying
// what it is otherwise.
func Check(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		return fmt.Errorf("%s is mode %o, want 0600", path, perm)
	}
	return nil
}
