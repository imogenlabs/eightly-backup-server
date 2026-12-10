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

// Restrict replaces f's access list with one entry, full control for the
// account this process runs as, and stops it inheriting its folder's. It goes
// by f's path, because a handle opened for writing may not change an access
// list.
func Restrict(f *os.File) error {
	sid, err := currentUser()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, nil)
	// TrusteeValueFromSID keeps only the address, which Go does not track;
	// the buffer behind sid must live until the list is built.
	runtime.KeepAlive(sid)
	if err != nil {
		return fmt.Errorf("build access list for %s: %w", f.Name(), err)
	}
	if err := windows.SetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil); err != nil {
		return fmt.Errorf("set access list on %s: %w", f.Name(), err)
	}
	return nil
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
		// generic right Restrict grants as is, or as the file rights it maps to.
		const need = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE
		if ace.Mask&windows.GENERIC_ALL == 0 && ace.Mask&need != need {
			return fmt.Errorf("%s does not let its owner read and write (rights %#x)", path, ace.Mask)
		}
	}
	return nil
}
