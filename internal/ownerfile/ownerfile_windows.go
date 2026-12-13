//go:build windows

package ownerfile

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// currentUser returns the security identifier of the account this process
// runs as.
func currentUser() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read this account's identity: %w", err)
	}
	return u.User.Sid, nil
}

// CreateNew creates path, which must not exist, with a protected access list
// holding one entry, full control for the account this process runs as, and
// opens it for reading and writing. The list is part of the call that creates
// the file, so no other account can open it before it applies.
func CreateNew(path string) (*os.File, error) {
	sid, err := currentUser()
	if err != nil {
		return nil, err
	}
	// D:P = a protected access list; A;;FA = allow full file access.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + sid.String() + ")")
	if err != nil {
		return nil, fmt.Errorf("build access list for %s: %w", path, err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		&sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(sd)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	// A drive without access lists (FAT, exFAT) takes the file and drops the
	// list without an error. Nothing secret may be written there.
	if err := Check(path); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("cannot keep %s private on this drive: %w", path, err)
	}
	return f, nil
}

// Check returns nil when the file at path has a protected access list whose
// every entry grants the account this process runs as, and an error saying
// what is wrong otherwise.
func Check(path string) error {
	sid, err := currentUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read access list of %s: %w", path, err)
	}
	return checkDescriptor(sd, sid, path)
}

// CheckHandle is Check for a file that is already open, read through its
// handle: the same test, on the file the handle is open on.
func CheckHandle(h windows.Handle, name string) error {
	sid, err := currentUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read access list of %s: %w", name, err)
	}
	return checkDescriptor(sd, sid, name)
}

func checkDescriptor(sd *windows.SECURITY_DESCRIPTOR, sid *windows.SID, path string) error {
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("%s inherits its folder's access list", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%s has no access list: %w", path, err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		return errors.New(path + " has an empty access list")
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%s: entry %d is not an allow entry", path, i)
		}
		who := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !who.Equals(sid) {
			return fmt.Errorf("%s also grants %s", path, who.String())
		}
		// The owner must be able to read and write. Windows may store the
		// generic right CreateNew grants as is, or as the file rights it maps to.
		const need = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE
		if ace.Mask&windows.GENERIC_ALL == 0 && ace.Mask&need != need {
			return fmt.Errorf("%s does not let its owner read and write (rights %#x)", path, ace.Mask)
		}
	}
	return nil
}
