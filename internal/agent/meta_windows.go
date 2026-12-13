//go:build windows

package agent

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// noFollow: os.Root on Windows already refuses links that leave the folder.
const noFollow = 0

func fileOwner(os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }

// isRoot is true when the process is elevated (an administrator prompt).
func isRoot() bool { return windows.GetCurrentProcessToken().IsElevated() }

func readXattrsFd(*os.File) (map[string][]byte, int) { return nil, 0 }

func readXattrsPath(string) (map[string][]byte, int) { return nil, 0 }

func setXattr(*os.File, string, []byte) error { return errors.ErrUnsupported }

func removeXattr(*os.File, string) error { return nil }

// linkCount is how many names the open file has, read from its handle (Go's
// FileInfo does not carry it on Windows).
func linkCount(f *os.File) (uint64, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return 0, err
	}
	return uint64(info.NumberOfLinks), nil
}

func xattrUnsupported(err error) bool { return errors.Is(err, errors.ErrUnsupported) }

// isLinkError: on Windows os.Root reports a link that leaves the folder as an
// ordinary error, so nothing is mistaken for a skipped item.
func isLinkError(error) bool { return false }

// linkUnsupported reports a hard link refused because the volume has none
// (FAT, exFAT, some network shares).
func linkUnsupported(err error) bool {
	const errorNotSupported, errorInvalidFunction = syscall.Errno(50), syscall.Errno(1)
	return errors.Is(err, errors.ErrUnsupported) || errors.Is(err, errorNotSupported) || errors.Is(err, errorInvalidFunction)
}

func setLinkTime(*os.Root, string, time.Time) error { return nil }

// fileIdentity names the open file: its volume and file index, and how many
// names it has. ok is false when the volume gives no stable file index.
func fileIdentity(f *os.File) (id fileID, links uint64, ok bool) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return fileID{}, 0, false
	}
	idx := uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
	if idx == 0 {
		return fileID{}, 0, false
	}
	return fileID{dev: uint64(info.VolumeSerialNumber), ino: idx}, uint64(info.NumberOfLinks), true
}

// crossDevice reports a hard link refused because the two names are on
// different volumes (ERROR_NOT_SAME_DEVICE).
func crossDevice(err error) bool {
	return errors.Is(err, syscall.Errno(17)) || errors.Is(err, syscall.EXDEV)
}
