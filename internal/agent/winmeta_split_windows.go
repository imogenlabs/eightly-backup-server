//go:build windows

package agent

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

// copyAccessListFrom gives to, a new private file, the access list of the
// file at name (the very file before describes), so a name split off a file
// with other names is never more open than the file it replaces. Anything
// that cannot be read or set is an error, and nothing is written.
func copyAccessListFrom(root *os.Root, name string, before os.FileInfo, to *os.File) error {
	old, err := root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer old.Close()
	if fi, err := old.Stat(); err != nil || !os.SameFile(fi, before) {
		return fmt.Errorf("it changed while the restore ran")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(old.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	// Inherited entries come back from the folder, the same one as the
	// replaced file's; a protected list is copied as it is.
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	err = windows.SetSecurityInfo(windows.Handle(to.Fd()), windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(old)
	runtime.KeepAlive(to)
	return err
}
