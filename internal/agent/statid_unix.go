//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// statFileID extracts a stable (dev, ino) file identity from fi without
// reopening the file.
func statFileID(_ *os.Root, _ string, fi os.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true //nolint:unconvert
}
