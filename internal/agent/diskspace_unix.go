//go:build unix

package agent

import "golang.org/x/sys/unix"

func platformDiskFreeBytes(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, nil
	}
	bavail := uint64(st.Bavail)
	bsize := uint64(st.Bsize)
	if bavail > ^uint64(0)/bsize {
		return ^uint64(0), nil
	}
	return bavail * bsize, nil
}

// platformDiskFreeInodes returns the free inodes. A filesystem that reports no
// inode total (btrfs, for one, allocates them as needed) counts as unknown.
func platformDiskFreeInodes(path string) (uint64, bool, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, false, err
	}
	if st.Files == 0 {
		return 0, false, nil
	}
	return uint64(st.Ffree), true, nil
}
