//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileRenameInformation is FILE_RENAME_INFORMATION; ReplaceIfExists shares
// its first bytes with the flags word, and zero means never replace.
type fileRenameInformation struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

// renameNoReplace moves oldname to newname, both in the same folder under
// root, and fails with fs.ErrExist if anything is at newname: the check and
// the move are one call, which every Windows file system (FAT and exFAT
// included) accepts. The file is opened relative to the folder handle from
// root, by plain name, and renamed relative to that same handle.
func renameNoReplace(root *os.Root, oldname, newname string) error {
	if filepath.Dir(oldname) != filepath.Dir(newname) {
		return fmt.Errorf("rename %s: not in the same folder as %s", oldname, newname)
	}
	from, to := filepath.Base(oldname), filepath.Base(newname)
	if err := checkSingleName(from); err != nil {
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: err}
	}
	if err := checkSingleName(to); err != nil {
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: err}
	}
	dir, err := root.Open(filepath.Dir(newname))
	if err != nil {
		return err
	}
	defer dir.Close()
	us, err := windows.NewNTUnicodeString(from)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: err}
	}
	oa := &windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(dir.Fd()), ObjectName: us, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(*oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, windows.DELETE|windows.SYNCHRONIZE, oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	runtime.KeepAlive(us)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: ntErr(err)}
	}
	defer windows.CloseHandle(h)
	p16, err := windows.UTF16FromString(to)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: err}
	}
	n := (len(p16) - 1) * 2
	size := int(unsafe.Offsetof(fileRenameInformation{}.FileName)) + n
	if s := int(unsafe.Sizeof(fileRenameInformation{})); size < s {
		size = s
	}
	buf := make([]uint64, (size+7)/8) // 8-byte aligned, as the handle field needs
	ri := (*fileRenameInformation)(unsafe.Pointer(&buf[0]))
	ri.RootDirectory = windows.Handle(dir.Fd())
	ri.FileNameLength = uint32(n)
	copy(unsafe.Slice(&ri.FileName[0], len(p16)-1), p16[:len(p16)-1])
	err = windows.NtSetInformationFile(h, &iosb, (*byte)(unsafe.Pointer(&buf[0])), uint32(size), windows.FileRenameInformation)
	runtime.KeepAlive(dir)
	if err != nil {
		if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
			return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: fs.ErrExist}
		}
		if errors.Is(err, windows.STATUS_NOT_SUPPORTED) || errors.Is(err, windows.STATUS_INVALID_PARAMETER) {
			return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: fmt.Errorf("%w (%v)", errors.ErrUnsupported, err)}
		}
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: ntErr(err)}
	}
	return nil
}

// ntErr turns an NT status into the Windows error it stands for, so messages
// read as the rest of the agent's do.
func ntErr(err error) error {
	var st windows.NTStatus
	if errors.As(err, &st) {
		return st.Errno()
	}
	return err
}
