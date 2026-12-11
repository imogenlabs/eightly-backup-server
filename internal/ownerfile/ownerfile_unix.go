//go:build !windows

package ownerfile

import (
	"fmt"
	"os"
)

// CreateNew creates path, which must not exist, with mode 0600, and opens it
// for reading and writing.
func CreateNew(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	// The umask can only take bits away; this makes it exactly 0600.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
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
