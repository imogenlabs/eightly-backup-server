//go:build windows

package agent

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// noFollow: os.Root on Windows already refuses links that leave the folder.
const noFollow = 0

func fileOwner(os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }

func isRoot() bool { return false }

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

func setLinkTime(*os.Root, string, time.Time) error { return nil }
