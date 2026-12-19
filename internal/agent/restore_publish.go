package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// writeInPlace writes over an existing file the way restores always did: it is
// opened (never through a link) and truncated, so it keeps its permissions,
// owner and access list.
func writeInPlace(root *os.Root, name string, before os.FileInfo, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error), me *metaEntry, pol metaPolicy, res *RestoreResult) (int64, error) {
	return writeInPlaceStream(root, name, before, func(w io.Writer) (int64, error) {
		return writeChunks(w, entries, fetch)
	}, me, pol, res)
}

func writeInPlaceStream(root *os.Root, name string, before os.FileInfo, writeBody func(io.Writer) (int64, error), me *metaEntry, pol metaPolicy, res *RestoreResult) (int64, error) {
	if res.clashes(root, name) {
		return 0, errSameName
	}
	// Opened without truncating, so a refusal below leaves it untouched.
	f, err := root.OpenFile(name, os.O_WRONLY|noFollow, 0)
	if err != nil {
		return 0, err
	}
	// Only the file that was there when the restore started is written into.
	if now, serr := f.Stat(); serr != nil || !sameItem(before, now) {
		f.Close()
		return 0, fmt.Errorf("it changed while the restore ran, and was left as it is")
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return 0, fmt.Errorf("it changed while the restore ran")
	}
	// Writing into a file with other names would change it under those
	// names too, which may be outside the restore folder.
	n, err := linkCount(f)
	if err != nil {
		f.Close()
		return 0, fmt.Errorf("could not tell whether it has other names: %w", err)
	}
	if n > 1 && !res.othersAreFollowers(root, name, fi, n) {
		f.Close()
		return 0, fmt.Errorf("it has %d names (hard links), so writing into it would change the others too; remove it or restore into an empty folder", n)
	}
	// Windows attributes and creation time go on through a second handle on
	// this file; its owner and access list stay as they are.
	wf, err := openWinFile(f, me, pol)
	if err != nil {
		f.Close()
		return 0, err
	}
	defer wf.close()
	if err := f.Truncate(0); err != nil {
		f.Close()
		return 0, err
	}
	if me != nil {
		// The file keeps the access list it has: a macOS list is never put
		// on a file written in place.
		pol.keepACL = true
		if _, _, err := applyMeta(f, *me, pol, res); err != nil {
			f.Close()
			return 0, err
		}
	}
	written, err := writeBody(f)
	if err == nil && me != nil {
		applyCapability(f, *me, pol, res)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return written, err
	}
	if me != nil && me.MTime != 0 {
		t := time.Unix(0, me.MTime)
		if err := root.Chtimes(name, t, t); err != nil {
			return written, fmt.Errorf("set its time: %w", err)
		}
	}
	now, lerr := root.Lstat(name)
	if lerr != nil || !os.SameFile(now, fi) {
		return written, fmt.Errorf("it was replaced by something else while the restore ran")
	}
	res.noteInfo(root, name, now) // the file just checked, not a new lookup
	if err := wf.setCreation(); err != nil {
		return written, fmt.Errorf("set its creation time: %w", err)
	}
	if err := wf.finish(me, pol, res); err != nil {
		return written, fmt.Errorf("the file is written, but %w", err)
	}
	return written, nil
}

// publishLink adds the finished file at its name; tests replace it to stand in
// for a file system without hard links.
var publishLink = func(root *os.Root, oldname, newname string) error { return root.Link(oldname, newname) }

var errSameName = errors.New("another name in the backup is the same name in this folder on this file system; restore onto one that tells them apart")

// publish puts a finished temporary file at name. Without overwrite it never
// replaces anything: it uses a hard link, or on a file system without them a
// rename that refuses a taken name (addByRename).
//
// before is what was at the name when this file was planned (nil if
// nothing); with -overwrite (overwrite) exactly that item may be replaced, and
// if something else is there now it is left as it is. A name that was empty is
// added without replacing.
func publish(root *os.Root, tmp, name string, before os.FileInfo, overwrite bool, res *RestoreResult) error {
	if overwrite && before != nil {
		now, err := root.Lstat(name)
		if err != nil || !sameItem(before, now) {
			return fmt.Errorf("it changed while the restore ran, and was left as it is")
		}
		if res.clashes(root, name) {
			return errSameName
		}
		// A read-only file cannot be replaced on Windows. If the replacement
		// then fails, read-only goes back on.
		undo, err := clearReadOnly(root, name, before)
		if err != nil {
			return fmt.Errorf("could not clear read-only on the file being replaced: %w", err)
		}
		if err := root.Rename(tmp, name); err != nil {
			if uerr := undo(true); uerr != nil {
				res.ReadOnlyNotRestored = append(res.ReadOnlyNotRestored, filepath.ToSlash(name))
				res.leftOff(LeftReadOnly, filepath.ToSlash(name))
			}
			return err
		}
		undo(false)
		res.note(root, name)
		return nil
	}
	err := publishLink(root, tmp, name)
	switch {
	case err == nil:
		res.note(root, name)
		// The file is in place; a temporary name left behind is reported
		// at the end, not a failed restore.
		if rerr := root.Remove(tmp); rerr != nil {
			res.leftTemps = append(res.leftTemps, filepath.ToSlash(tmp))
		}
		return nil
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("something appeared at this name while the restore ran, and was left as it is")
	case linkUnsupported(err):
		if res.clashes(root, name) {
			return errSameName
		}
		if err := addByRename(root, tmp, name, overwrite); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("something appeared at this name while the restore ran, and was left as it is")
			}
			if errors.Is(err, errors.ErrUnsupported) {
				return fmt.Errorf("this file system cannot add a file without a chance of replacing one (%v); restore into an empty folder and pass -overwrite", err)
			}
			return err
		}
		res.note(root, name)
		return nil
	default:
		return fmt.Errorf("this file system cannot add a file without a chance of replacing one (%v); restore into an empty folder and pass -overwrite", err)
	}
}

// addByRename puts tmp at the empty name name without replacing anything that
// has appeared there: the rename itself refuses a name that is taken. On a
// file system that offers no such rename it returns an error that is
// errors.ErrUnsupported, unless lookFirst (-overwrite) allows looking at the
// name and then renaming onto it, which leaves the moment between the two.
func addByRename(root *os.Root, tmp, name string, lookFirst bool) error {
	err := renameNoReplace(root, tmp, name)
	if !lookFirst || !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if _, lerr := root.Lstat(name); lerr == nil {
		return fs.ErrExist
	} else if !errors.Is(lerr, fs.ErrNotExist) {
		return lerr
	}
	return root.Rename(tmp, name)
}

// restoreLink makes a symbolic link with the target the backup kept, written
// as text and never followed. With overwrite, whatever is at its name (never a
// folder; precheck refuses that) is replaced in one rename.
func restoreLink(root *os.Root, e metaEntry, before os.FileInfo, pol metaPolicy, overwrite bool, res *RestoreResult) error {
	name := filepath.FromSlash(e.Path)
	if overwrite && res.clashes(root, name) {
		return errSameName
	}
	// Only what the name held when the restore started is replaced; a name
	// that was empty then is added without replacing anything.
	if overwrite && before != nil {
		if now, err := root.Lstat(name); err != nil || !sameItem(before, now) {
			return fmt.Errorf("it changed while the restore ran, and was left as it is")
		}
	}
	if !overwrite || before == nil {
		if err := root.Symlink(e.Target, name); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("something appeared at this name while the restore ran, and was left as it is")
			}
			return err
		}
	} else {
		var b [8]byte
		rand.Read(b[:])
		tmp := filepath.Join(filepath.Dir(name), ".ebs-restore-"+hex.EncodeToString(b[:]))
		if err := root.Symlink(e.Target, tmp); err != nil {
			return err
		}
		if err := root.Rename(tmp, name); err != nil {
			root.Remove(tmp)
			return err
		}
	}
	if pol.owner && e.UID != nil && e.GID != nil {
		if err := root.Lchown(name, *e.UID, *e.GID); err != nil {
			return fmt.Errorf("set the owner: %w", err)
		}
	} else if e.UID != nil && e.GID != nil {
		// As for files: left off only where the link ended up with another owner.
		if fi, err := root.Lstat(name); err == nil {
			if uid, gid, ok := fileOwner(fi); !ok || uid != *e.UID || gid != *e.GID {
				res.leftOff(LeftOwners, e.Path)
			}
		}
	}
	if e.MTime != 0 {
		if err := setLinkTime(root, name, time.Unix(0, e.MTime)); err != nil {
			return fmt.Errorf("set its time: %w", err)
		}
	}
	res.note(root, name)
	return nil
}

func writeChunks(w io.Writer, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error)) (int64, error) {
	var written int64
	for _, e := range entries {
		dig := fmt.Sprintf("%x", e.Digest)
		data, err := fetch(dig)
		if err != nil {
			return written, fmt.Errorf("download chunk %s: %w", dig[:12], err)
		}
		n, err := w.Write(data)
		written += int64(n)
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// createRestoreTemp makes a new, uniquely named hidden file in dir. The name
// is short and fixed: the restored file's own name can already be near the
// 255-byte limit.
func createRestoreTemp(root *os.Root, dir string, perm os.FileMode) (string, *os.File, error) {
	for i := 0; i < 100; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", nil, err
		}
		name := filepath.Join(filepath.FromSlash(dir), ".ebs-restore-"+hex.EncodeToString(b[:]))
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return name, f, err
	}
	return "", nil, fmt.Errorf("could not create a temporary file in %s", dir)
}

// canAddWithoutReplacing reports whether dest's file system can add a name
// without a chance of replacing one, which a restore without -overwrite
// needs: with a hard link, or else a rename that refuses a taken name.
// It works in a new folder of its own, so no name in the restore folder is
// ever touched.
func canAddWithoutReplacing(root *os.Root) error {
	pd, err := makeProbeDir(root, ".")
	if err != nil {
		return err
	}
	defer root.Remove(pd) // only once empty: anything else put there stays
	a, b := filepath.Join(pd, "a"), filepath.Join(pd, "b")
	f, err := root.OpenFile(a, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	defer root.Remove(a)
	err = publishLink(root, a, b)
	if err != nil && linkUnsupported(err) {
		beforeProbeRename(b)
		err = renameNoReplace(root, a, b)
	}
	if err != nil {
		return err
	}
	return root.Remove(b)
}

// sameItem reports whether two Lstat results are the same unchanged item. The
// inode alone is not enough: a file system can give a new file the number of
// one just deleted, so its type, time and size must match too.
func sameItem(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode().Type() == b.Mode().Type() && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}
