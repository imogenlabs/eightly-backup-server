//go:build !windows

package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// noFollow makes an open fail on a symbolic link instead of following it, and
// return at once on a FIFO swapped in after the walk instead of waiting for a
// writer (the file is then skipped as not a regular file).
const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func fileOwner(fi os.FileInfo) (uid, gid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func isRoot() bool { return os.Geteuid() == 0 }

// readXattrsFd reads every extended attribute of an open file. One it cannot
// read is left out and counted, never fails the backup.
func readXattrsFd(f *os.File) (map[string][]byte, int) {
	fd := int(f.Fd())
	return readXattrs(
		func(b []byte) (int, error) { return unix.Flistxattr(fd, b) },
		func(name string, b []byte) (int, error) { return unix.Fgetxattr(fd, name, b) })
}

// readXattrsPath reads the extended attributes of a folder, never following a
// link.
func readXattrsPath(p string) (map[string][]byte, int) {
	return readXattrs(
		func(b []byte) (int, error) { return unix.Llistxattr(p, b) },
		func(name string, b []byte) (int, error) { return unix.Lgetxattr(p, name, b) })
}

func readXattrs(list func([]byte) (int, error), get func(string, []byte) (int, error)) (map[string][]byte, int) {
	size, err := list(nil)
	if err != nil {
		if xattrUnsupported(err) {
			return nil, 0
		}
		return nil, 1 // the list itself is not readable here
	}
	if size == 0 {
		return nil, 0
	}
	buf := make([]byte, size)
	if size, err = list(buf); err != nil {
		return nil, 1
	}
	out := map[string][]byte{}
	skipped := 0
	for _, name := range bytes.Split(buf[:size], []byte{0}) {
		if len(name) == 0 {
			continue
		}
		n, err := get(string(name), nil)
		if err != nil {
			if !errors.Is(err, errNoAttr) {
				skipped++ // removed meanwhile is not a loss; anything else is counted
			}
			continue
		}
		val := make([]byte, n)
		if n > 0 {
			if n, err = get(string(name), val); err != nil {
				skipped++
				continue
			}
		}
		out[string(name)] = val[:n]
	}
	if len(out) == 0 {
		return nil, skipped
	}
	return out, skipped
}

// linkCount is how many names the open file has.
func linkCount(f *os.File) (uint64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink), nil
	}
	return 0, errors.New("the file's link count is not available")
}

// removeXattr removes an attribute from an open file; one that is not there,
// or a file system without attributes, is not an error.
func removeXattr(f *os.File, name string) error {
	err := unix.Fremovexattr(int(f.Fd()), name)
	if err == nil || errors.Is(err, errNoAttr) || xattrUnsupported(err) {
		return nil
	}
	return err
}

func setXattr(f *os.File, name string, val []byte) error {
	return unix.Fsetxattr(int(f.Fd()), name, val, 0)
}

func xattrUnsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP)
}

// linkUnsupported reports a hard link refused because the file system has
// none (FAT and exFAT give EPERM; others ENOTSUP or ENOSYS), not because of a
// failure such as a full disk.
func linkUnsupported(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS)
}

// isLinkError reports an open refused because the path is a symbolic link.
func isLinkError(err error) bool { return errors.Is(err, syscall.ELOOP) }

// setLinkTime sets a symbolic link's own time, never its target's: the parent
// folder is opened through root and the link changed inside it by name.
func setLinkTime(root *os.Root, name string, t time.Time) error {
	dir, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer dir.Close()
	ts := unix.NsecToTimespec(t.UnixNano())
	return unix.UtimesNanoAt(int(dir.Fd()), filepath.Base(name), []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
}

// fileIdentity names the open file: its device and inode, and how many names
// it has. ok is false when the system does not say.
func fileIdentity(f *os.File) (id fileID, links uint64, ok bool) {
	fi, err := f.Stat()
	if err != nil {
		return fileID{}, 0, false
	}
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat {
		return fileID{}, 0, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, uint64(st.Nlink), true //nolint:unconvert
}

// crossDevice reports a hard link refused because the two names are on
// different file systems.
func crossDevice(err error) bool { return errors.Is(err, unix.EXDEV) }
