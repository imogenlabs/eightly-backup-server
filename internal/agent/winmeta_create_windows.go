//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
)

// createPrivateFile creates the file name in the folder parent (a handle from
// os.Root), with an owner-only, protected access list given in the same call
// that creates it, so no other account can ever open it. This is how os.Root
// itself creates files, relative to a folder handle, with one addition: the
// descriptor. The name must be one plain component; the call fails if
// anything exists at it, so nothing existing is ever followed or replaced.
func createPrivateFile(parent *os.File, name string) (*os.File, error) {
	if err := checkSingleName(name); err != nil {
		return nil, &os.PathError{Op: "create", Path: name, Err: err}
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// D:P = protected list; A;;FA = allow full file access to this account only.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: name, Err: err}
	}
	const (
		access = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
			windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_READ_EA |
			windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | windows.SYNCHRONIZE
		options = windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT
	)
	var h windows.Handle
	for _, attrs := range []uint32{windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, windows.OBJ_CASE_INSENSITIVE} {
		oa := &windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(parent.Fd()), ObjectName: us, Attributes: attrs, SecurityDescriptor: sd}
		oa.Length = uint32(unsafe.Sizeof(*oa))
		var iosb windows.IO_STATUS_BLOCK
		err = windows.NtCreateFile(&h, access, oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_CREATE, options, 0, 0)
		runtime.KeepAlive(parent)
		runtime.KeepAlive(sd)
		runtime.KeepAlive(us)
		// A Windows that does not accept the no-reparse flag is asked again
		// without it: creating one new name never follows anything.
		if !errors.Is(err, windows.STATUS_INVALID_PARAMETER) {
			break
		}
	}
	if err != nil {
		if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
			return nil, &os.PathError{Op: "create", Path: name, Err: fs.ErrExist}
		}
		return nil, &os.PathError{Op: "create", Path: name, Err: err}
	}
	// A drive without access lists (FAT, exFAT) takes the file and drops the
	// list without an error. Look before anything is written; if the list is
	// not what was asked for, delete the file through its handle and stop.
	if cerr := ownerOnlyCheck(h, name); cerr != nil {
		del := struct{ DeleteFile uint32 }{1}
		windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), uint32(unsafe.Sizeof(del)))
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %v", errCannotKeepList, cerr)
	}
	return os.NewFile(uintptr(h), name), nil
}

// ownerOnlyCheck is a seam so a test can stand in for a drive that drops
// access lists.
var ownerOnlyCheck = func(h windows.Handle, name string) error { return ownerfile.CheckHandle(h, name) }

// errCannotKeepList is what a restore stops with when the destination cannot
// keep the saved access list.
var errCannotKeepList = errors.New("the destination drive cannot keep the saved access list (a FAT or exFAT drive, or a share without access lists); restore onto an NTFS drive, or pass -ignore-acls to restore without owners and access lists")
