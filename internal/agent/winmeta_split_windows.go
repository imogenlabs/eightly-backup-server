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
	if _, _, err := sd.DACL(); err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	// The list is set exactly as the replaced file has it, inherited entries
	// included (SetKernelObjectSecurity, as applySD does): rebuilding them
	// from this folder could add access, since a hard link can sit in a
	// folder other than the one the file was created in.
	// Ask for the list to be marked auto-inherited again when it was.
	if ctl&windows.SE_DACL_AUTO_INHERITED != 0 {
		if err := sd.SetControl(windows.SE_DACL_AUTO_INHERIT_REQ, windows.SE_DACL_AUTO_INHERIT_REQ); err != nil {
			return err
		}
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	err = windows.SetKernelObjectSecurity(windows.Handle(to.Fd()), info, sd)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(old)
	runtime.KeepAlive(to)
	return err
}
