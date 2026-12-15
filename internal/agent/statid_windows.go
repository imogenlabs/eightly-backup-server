//go:build windows

package agent

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// statFileID reads a Windows file's (volume serial, file index) using
// FILE_READ_ATTRIBUTES and FILE_OPEN_REPARSE_POINT so restrictive DACLs that
// deny GENERIC_READ still succeed and reparse points/symlinks are never followed.
func statFileID(root *os.Root, name string, fi os.FileInfo) (fileID, bool) {
	if fi == nil || fi.Mode()&os.ModeSymlink != 0 {
		return fileID{}, false
	}
	parent, err := root.Open(filepath.Dir(name))
	if err != nil {
		return fileID{}, false
	}
	defer parent.Close()
	h, err := openRelative(parent, filepath.Base(name), windows.FILE_READ_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT, nil)
	if err != nil {
		return fileID{}, false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fileID{}, false
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fileID{}, false
	}
	id := fileID{
		dev: uint64(info.VolumeSerialNumber),
		ino: uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
	}
	if id.ino == 0 {
		return fileID{}, false
	}
	return id, true
}
