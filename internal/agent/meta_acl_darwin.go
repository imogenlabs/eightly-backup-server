package agent

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// macOS keeps access lists (what `ls -le` shows) as file security data, not as
// extended attributes, and has no system call for them: only the C library
// reads and writes them. The agent is built without cgo, so it loads the C
// library at run time (purego) and calls it directly.

const aclTypeExtended = 0x100 // ACL_TYPE_EXTENDED

var (
	aclOnce     sync.Once
	aclLoadErr  error
	aclGetFd    func(fd int32, t int32) uintptr
	aclGetLink  func(path string, t int32) uintptr
	aclToText   func(acl uintptr, n *int) *byte
	aclFromText func(text string) uintptr
	aclSetFd    func(fd int32, acl uintptr, t int32) int32
	aclInit     func(n int32) uintptr
	aclFree     func(p uintptr) int32
	cErrno      func() *int32
)

// errACLText means the saved access list could not be read back as text on
// this Mac (not a valid list, or a name that cannot be resolved). A list that
// names a user or group by its saved id still reads back when the account is
// gone: it is applied and matches nobody.
var errACLText = errors.New("its saved access list could not be read back on this Mac")

// errACLUnavailable means the system library could not be loaded.
var errACLUnavailable = errors.New("the system's access list functions are not available")

func loadACL() error {
	aclOnce.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			aclLoadErr = fmt.Errorf("%w: load the system library: %v", errACLUnavailable, err)
			return
		}
		defer func() {
			if r := recover(); r != nil {
				aclLoadErr = fmt.Errorf("%w: find the access list functions: %v", errACLUnavailable, r)
			}
		}()
		purego.RegisterLibFunc(&aclGetFd, lib, "acl_get_fd_np")
		purego.RegisterLibFunc(&aclGetLink, lib, "acl_get_link_np")
		purego.RegisterLibFunc(&aclToText, lib, "acl_to_text")
		purego.RegisterLibFunc(&aclFromText, lib, "acl_from_text")
		purego.RegisterLibFunc(&aclSetFd, lib, "acl_set_fd_np")
		purego.RegisterLibFunc(&aclInit, lib, "acl_init")
		purego.RegisterLibFunc(&aclFree, lib, "acl_free")
		purego.RegisterLibFunc(&cErrno, lib, "__error")
	})
	return aclLoadErr
}

// withErrno runs fn on one thread, so the error number read afterwards is the
// one fn's last call set. It is cleared first: a call that succeeds leaves it
// alone.
func withErrno(fn func()) unix.Errno {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	*cErrno() = 0
	fn()
	return unix.Errno(*cErrno())
}

// aclText turns a list into text and frees it.
func aclText(acl uintptr) (string, error) {
	var n int
	var p *byte
	if e := withErrno(func() { p = aclToText(acl, &n) }); p == nil {
		aclFree(acl)
		return "", fmt.Errorf("write the access list as text: %w", e)
	}
	s := string(unsafe.Slice(p, n))
	aclFree(uintptr(unsafe.Pointer(p)))
	aclFree(acl)
	return s, nil
}

// readACLResult turns a get call's result into the saved form: nil when it
// could not be read (and 1 counted unless the file system has no lists), a
// pointer to "" when the item has none.
func readACLResult(acl uintptr, e unix.Errno) (*string, int) {
	if acl == 0 {
		switch e {
		case unix.ENOENT: // macOS says "no list" this way
			s := ""
			return &s, 0
		case unix.ENOTSUP, unix.ENOSYS:
			return nil, 0 // a file system without access lists
		}
		return nil, 1
	}
	s, err := aclText(acl)
	if err != nil {
		return nil, 1
	}
	return &s, 0
}

// readACLFd reads an open file's access list.
func readACLFd(f *os.File) (*string, int) {
	if loadACL() != nil {
		return nil, 1
	}
	var acl uintptr
	e := withErrno(func() { acl = aclGetFd(int32(f.Fd()), aclTypeExtended) })
	runtime.KeepAlive(f)
	return readACLResult(acl, e)
}

// readACLPath reads a folder's access list by path, never following a link.
func readACLPath(p string) (*string, int) {
	if loadACL() != nil {
		return nil, 1
	}
	var acl uintptr
	e := withErrno(func() { acl = aclGetLink(p, aclTypeExtended) })
	if acl == 0 && e == unix.ENOENT {
		// For a path, ENOENT also means the path is gone: that is not "none".
		if _, err := os.Lstat(p); err != nil {
			return nil, 1
		}
	}
	return readACLResult(acl, e)
}

// setACL puts a saved access list on an open file or folder.
func setACL(f *os.File, text string) error {
	if err := loadACL(); err != nil {
		return err
	}
	var acl uintptr
	if e := withErrno(func() { acl = aclFromText(text) }); acl == 0 {
		return fmt.Errorf("%w (%v)", errACLText, e)
	}
	defer aclFree(acl)
	var rc int32
	e := withErrno(func() { rc = aclSetFd(int32(f.Fd()), acl, aclTypeExtended) })
	runtime.KeepAlive(f)
	if rc != 0 {
		return e
	}
	return nil
}

// clearACL removes any access list, such as one a new file took from its
// folder. A file system without lists is not an error.
func clearACL(f *os.File) error {
	if err := loadACL(); err != nil {
		return err
	}
	acl := aclInit(0)
	if acl == 0 {
		return errors.New("make an empty access list")
	}
	defer aclFree(acl)
	var rc int32
	e := withErrno(func() { rc = aclSetFd(int32(f.Fd()), acl, aclTypeExtended) })
	runtime.KeepAlive(f)
	if rc != 0 && e != unix.ENOENT && e != unix.ENOTSUP && e != unix.ENOSYS {
		return e
	}
	return nil
}
