package agent

import "golang.org/x/sys/unix"

func renameExcl(dirfd int, oldname, newname string) error {
	return unix.RenameatxNp(dirfd, oldname, dirfd, newname, unix.RENAME_EXCL)
}
