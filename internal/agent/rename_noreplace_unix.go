//go:build linux || darwin

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// renameNoReplace moves oldname to newname, both in the same folder under
// root, and fails with fs.ErrExist if anything is at newname: the check and
// the move are one call. The folder is opened through root, and the rename
// is made inside it by plain name. A file system that has no such rename
// gives an error that is errors.ErrUnsupported.
func renameNoReplace(root *os.Root, oldname, newname string) error {
	if filepath.Dir(oldname) != filepath.Dir(newname) {
		return fmt.Errorf("rename %s: not in the same folder as %s", oldname, newname)
	}
	dir, err := root.Open(filepath.Dir(newname))
	if err != nil {
		return err
	}
	defer dir.Close()
	fd := int(dir.Fd())
	err = renameExcl(fd, filepath.Base(oldname), filepath.Base(newname))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: fmt.Errorf("%w (%v)", errors.ErrUnsupported, err)}
	default:
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: err}
	}
}
