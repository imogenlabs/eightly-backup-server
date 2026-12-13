package agent

import "golang.org/x/sys/unix"

func renameExcl(dirfd int, oldname, newname string) error {
	return unix.Renameat2(dirfd, oldname, dirfd, newname, unix.RENAME_NOREPLACE)
}
