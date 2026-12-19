//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// captureWinFolder reads a folder's Windows fields from its own handle, only
// if what it opened is the folder the walk saw (fi); otherwise they are left
// out and counted as unread.
func captureWinFolder(path string, fi os.FileInfo, e *metaEntry, rec *metaRecorder) {
	f, err := os.Open(path)
	if err != nil {
		rec.unreadWin++
		return
	}
	defer f.Close()
	if now, err := f.Stat(); err != nil || !now.IsDir() || !os.SameFile(now, fi) {
		rec.unreadWin++
		return
	}
	captureWin(f, e, rec)
}

// probeWinLists refuses, before anything is made, a destination drive that
// cannot hold an access list (FAT, exFAT), when this restore would put a saved
// access list on a file or folder it makes. A restore that puts back only
// attributes and times (no key, -ignore-acls, ...) is not checked. The probe
// is removed through its handle so a replacement at its name is never deleted.
func probeWinLists(root *os.Root, plan *restorePlan, meta map[string]metaEntry, pol metaPolicy) error {
	for name, kind := range plan.kinds {
		if kind == kindDir && plan.before[name] != nil {
			continue
		}
		e := meta[name]
		if !winReplaces(&e, pol) {
			continue
		}
		return probeWinListsOnce(root)
	}
	return nil
}

func probeWinListsOnce(root *os.Root) error {
	_, f, err := createRestoreTempPrivate(root, ".")
	if errors.Is(err, errCannotKeepList) {
		return err
	}
	if err != nil {
		// The check could not be made here (the restore folder may not
		// let this account add a file while the folder receiving one
		// does): the restore goes on, and each item is still checked when
		// it is made, before anything is written to it.
		return nil
	}
	if err := discardWinHandle(windows.Handle(f.Fd())); err != nil {
		f.Close()
		return fmt.Errorf("could not remove the access list probe: %w", err)
	}
	return f.Close()
}

func makeWinFolder(root *os.Root, d string, res *RestoreResult) error {
	name := filepath.FromSlash(d)
	parent, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer parent.Close()
	var f *os.File
	if !res.winPrivate[d] {
		// No saved access list goes on it: it keeps the access a new folder
		// gets there, but its identity is still recorded from the creating
		// handle, for putting back its attributes and times.
		h, err := openRelative(parent, filepath.Base(name), windows.FILE_READ_ATTRIBUTES, windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, nil)
		if err != nil {
			return err
		}
		f = os.NewFile(uintptr(h), name)
	} else {
		f, err = createPrivate(parent, filepath.Base(name), windows.FILE_DIRECTORY_FILE)
		if err != nil {
			return err
		}
	}
	defer f.Close()
	id, _, ok := fileIdentity(f)
	if !ok {
		// Not left behind: a retry would take it for a folder already there
		// and never put its fields back.
		if derr := discardWinHandle(windows.Handle(f.Fd())); derr != nil {
			if rerr := root.Remove(name); rerr != nil {
				return fmt.Errorf("cannot identify the new folder %s, and could not remove it: %v", d, rerr)
			}
		}
		return fmt.Errorf("cannot identify the new folder %s", d)
	}
	if res.winFolders == nil {
		res.winFolders = make(map[string]fileID)
	}
	res.winFolders[d] = id
	return nil
}

// ReOpenFile cannot reopen folders. Check the new handle against the one
// that created the folder and keep all writes on that same checked handle.
func finishWinFolder(root *os.Root, d string, e metaEntry, pol metaPolicy, res *RestoreResult) error {
	name := filepath.FromSlash(d)
	parent, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer parent.Close()
	sd := pol.winSD && len(e.SD) > 0
	h, err := openRelative(parent, filepath.Base(name), winMetaAccess(sd), windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return err
	}
	w := winFile{h: h, sd: sd, e: e}
	defer w.close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	id := fileID{dev: uint64(info.VolumeSerialNumber), ino: uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || id.ino == 0 || id != res.winFolders[d] {
		return fmt.Errorf("folder changed while the restore ran")
	}
	return w.finish(&e, pol, res)
}

// A path-based time change could reach a replacement after the ID check.
func (w *winFile) setFolderTimes() error {
	var times fileBasicInfo
	if w.e.CT != 0 {
		times.Creation = filetime(w.e.CT)
	}
	if w.e.MTime != 0 {
		times.Write = filetime(w.e.MTime)
		times.Access = times.Write
	}
	if times.Creation == 0 && times.Write == 0 {
		return nil
	}
	return w.setBasic(&times)
}
