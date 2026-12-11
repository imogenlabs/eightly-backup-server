//go:build windows

package agent

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// reopen gets a handle with other rights on the very file h is open on,
// without opening anything by name, so it cannot be sent elsewhere by a link
// swapped in meanwhile. Windows refuses this on a folder handle, which is why
// only files keep Windows fields.
func reopen(f *os.File, access uint32) (windows.Handle, error) {
	r, _, e := procReOpenFile.Call(f.Fd(), uintptr(access), shareAll, windows.FILE_FLAG_BACKUP_SEMANTICS)
	runtime.KeepAlive(f)
	if windows.Handle(r) == windows.InvalidHandle {
		return 0, e
	}
	return windows.Handle(r), nil
}

// machineID is this computer's SID, which identifies the machine whose
// accounts an access list names. Empty if it cannot be read.
func machineID() string {
	name, err := windows.ComputerName()
	if err != nil {
		return ""
	}
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		return ""
	}
	return sid.String()
}

// captureWin reads a file's attributes, creation time and descriptor from its
// open handle. What cannot be read is left out and counted once for the file;
// it never fails the backup.
func captureWin(f *os.File, e *metaEntry, rec *metaRecorder) {
	h := windows.Handle(f.Fd())
	if h == windows.InvalidHandle || h == 0 {
		// A closed file's handle would read this process's own descriptor.
		rec.unreadWin++
		return
	}
	unread := false
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err == nil {
		fa := maskFA(info.FileAttributes)
		e.FA = &fa
		e.CT = info.CreationTime.Nanoseconds()
	} else {
		unread = true
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err == nil && sd != nil && sd.IsValid() {
		b := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())...)
		if checkSD(b) == nil {
			e.SD = b
		} else {
			unread = true
		}
	} else {
		unread = true
	}
	runtime.KeepAlive(f)
	if e.FA != nil {
		rec.winFiles++
	}
	if len(e.SD) > 0 {
		rec.winPerms++
	}
	if unread {
		rec.unreadWin++
	}
}

// winEnableRestorePrivilege turns on the right to set any owner. Only
// SeRestorePrivilege: the backup right is left off so a backup still reads
// only what the account may read.
func winEnableRestorePrivilege() error {
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeRestorePrivilege"), &luid); err != nil {
		return err
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return err
	}
	// AdjustTokenPrivileges succeeds even when the account does not hold the
	// right, so look at the token itself.
	var n uint32
	windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &n)
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return err
	}
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0])).AllPrivileges() {
		if p.Luid == luid && p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0 {
			return nil
		}
	}
	return fmt.Errorf("this account does not hold the right to set owners")
}

// winFile is a second handle on a file being restored, with the rights to set
// its owner, access list, attributes and times.
type winFile struct {
	h    windows.Handle
	sd   bool
	e    metaEntry
	done bool
}

// openWinFile is nil (and every method a no-op) for a file with nothing
// Windows-specific to put back.
func openWinFile(f *os.File, me *metaEntry, pol metaPolicy) (*winFile, error) {
	if !winKept(me, pol) {
		return nil, nil
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES)
	sd := pol.winSD && len(me.SD) > 0
	if sd {
		access |= windows.WRITE_DAC | windows.WRITE_OWNER
	}
	h, err := reopen(f, access)
	if err != nil {
		return nil, fmt.Errorf("get the rights to set its attributes: %w", err)
	}
	return &winFile{h: h, sd: sd, e: *me}, nil
}

func (w *winFile) close() {
	if w != nil && w.h != 0 {
		windows.CloseHandle(w.h)
		w.h = 0
	}
}

// lock makes the file private to this account until its kept access list goes
// on, so its contents are never more open than the original's.
func (w *winFile) lock() error {
	if w == nil || !w.sd {
		return nil
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("read this account's identity: %w", err)
	}
	d, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := d.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(w.h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return fmt.Errorf("make it private while it is written: %w", err)
	}
	return nil
}

type fileBasicInfo struct {
	Creation, Access, Write, Change int64
	Attrs                           uint32
	_                               uint32
}

func filetime(unixNano int64) int64 {
	ft := windows.NsecToFiletime(unixNano)
	return int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
}

func (w *winFile) setBasic(bi *fileBasicInfo) error {
	return windows.SetFileInformationByHandle(w.h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(bi)), uint32(unsafe.Sizeof(*bi)))
}

// setCreation puts back the creation time (other times and attributes are left
// as they are: zero means unchanged).
func (w *winFile) setCreation() error {
	if w == nil || w.e.CT == 0 {
		return nil
	}
	return w.setBasic(&fileBasicInfo{Creation: filetime(w.e.CT)})
}

// finish puts on the kept owner, group and access list, then the attributes,
// read-only included, which goes on last of all because it would block the
// steps before it.
func (w *winFile) finish(me *metaEntry, pol metaPolicy, res *RestoreResult) error {
	if w == nil {
		return nil
	}
	if w.sd {
		if err := w.applySD(me.SD); err != nil {
			return err
		}
		res.WinPerms++
	}
	if me.FA != nil {
		fa := maskFA(*me.FA)
		if fa == 0 {
			fa = faNormal // zero would mean "leave as is"
		}
		if err := w.setBasic(&fileBasicInfo{Attrs: fa}); err != nil {
			return fmt.Errorf("could not set its attributes: %w", err)
		}
	}
	res.WinAttrs++
	return nil
}

// applySD checks the descriptor, then sets owner, group and access list, the
// list protected or not as the original's control bits say, so inherited
// entries come back as they were. The audit list is never touched.
func (w *winFile) applySD(b []byte) error {
	if err := checkSD(b); err != nil {
		return err
	}
	buf := append([]byte(nil), b...)
	// Ask for the list to be marked auto-inherited again when it was.
	if c := sdControl(b); c&windows.SE_DACL_AUTO_INHERITED != 0 {
		binary.LittleEndian.PutUint16(buf[2:], c|windows.SE_DACL_AUTO_INHERIT_REQ)
	}
	sd := (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&buf[0]))
	if !sd.IsValid() {
		return fmt.Errorf("its saved owner and access list are not valid")
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("its saved owner cannot be read")
	}
	group, _, _ := sd.Group()
	if _, _, err := sd.DACL(); err != nil {
		return fmt.Errorf("its saved access list cannot be read: %w", err)
	}
	info := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	if group != nil {
		info |= windows.GROUP_SECURITY_INFORMATION
	}
	if sdControl(b)&sdDACLProtected != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	// The descriptor is stored as it is: SetSecurityInfo would drop the
	// inherited entries of an unprotected list and not put them back.
	if err := windows.SetKernelObjectSecurity(w.h, info, sd); err != nil {
		return fmt.Errorf("could not set its owner and access list: %w", err)
	}
	runtime.KeepAlive(buf)
	return nil
}

// clearReadOnly clears read-only on the file about to be replaced, which
// Windows would otherwise refuse to replace. It opens the very file the
// restore checked (never a link's target), reads the attribute from the open
// handle, and refuses a file with other names, whose other names would change
// too. The returned function puts read-only back when the replacement fails.
func clearReadOnly(root *os.Root, name string, before os.FileInfo) (func(bool), error) {
	nothing := func(bool) {}
	if before.Mode()&os.ModeSymlink != 0 {
		return nothing, nil // a link is replaced as it is; its target is not touched
	}
	f, err := root.Open(name)
	if err != nil {
		return nothing, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(before, st) {
		return nothing, fmt.Errorf("it changed while the restore ran, and was left as it is")
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return nothing, err
	}
	if info.FileAttributes&faReadOnly == 0 {
		return nothing, nil
	}
	if info.NumberOfLinks > 1 {
		return nothing, fmt.Errorf("it is read-only and has %d names (hard links), so clearing read-only would change the others too; remove it or restore into an empty folder", info.NumberOfLinks)
	}
	h, err := reopen(f, windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return nothing, err
	}
	defer windows.CloseHandle(h)
	if err := setAttrsOn(h, info.FileAttributes&^faReadOnly); err != nil {
		return nothing, err
	}
	return func(failed bool) {
		if !failed {
			return
		}
		// Put read-only back on the same file, if it is still at the name.
		g, err := root.Open(name)
		if err != nil {
			return
		}
		defer g.Close()
		if st, err := g.Stat(); err != nil || !os.SameFile(before, st) {
			return
		}
		if h, err := reopen(g, windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES); err == nil {
			setAttrsOn(h, info.FileAttributes)
			windows.CloseHandle(h)
		}
	}, nil
}

// setAttrsOn sets a file's attributes through a handle, keeping only the bits
// a restore may set; none left means normal.
func setAttrsOn(h windows.Handle, fa uint32) error {
	fa &= faKeptBits
	if fa == 0 {
		fa = faNormal
	}
	bi := fileBasicInfo{Attrs: fa}
	return windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
}
