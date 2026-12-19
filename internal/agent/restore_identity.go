package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// After a file is put in place, the restore checks that the name still holds
// the file it wrote. Where a file keeps its file ID through a rename (NTFS,
// ext4, APFS) the ID is the check. FAT and exFAT give a file a new ID when it
// is renamed, so there the check is the file's contents: they are hashed as
// they are written and the file at the name is read back and compared.

// publishedSameFile compares two files by ID for the check after publishing;
// tests replace it to stand in for a drive whose IDs change on rename.
var publishedSameFile = os.SameFile

// afterPublish is called between publishing a file and checking it; tests use
// it to swap the file at that moment.
var afterPublish = func() {}

// beforeDropOwnerRead is called after a published file's contents passed the
// check and before owner read is taken off it; tests swap the name there.
var beforeDropOwnerRead = func() {}

// beforeProbeRename is called just before the file-ID probe renames onto its
// own file; tests use it to swap that file.
var beforeProbeRename = func(name string) {}

// idsSurviveRename reports, once per folder, whether files in dir (a path in
// the restore folder, "." for its top) keep their ID through a rename. When it
// cannot tell, it says no.
func (r *RestoreResult) idsSurviveRename(root *os.Root, dir string) bool {
	if v, ok := r.idsByDir[dir]; ok {
		return v
	}
	if r.idsByDir == nil || (r.stream != nil && len(r.idsByDir) >= 1024) {
		r.idsByDir = map[string]bool{}
	}
	r.idsByDir[dir] = r.probeIDs(root, dir)
	return r.idsByDir[dir]
}

func (r *RestoreResult) probeIDs(root *os.Root, dir string) bool {
	// The way a file is put in place over an existing name: rename one file
	// over another and see whether it kept its ID. It is done in a new folder
	// of the probe's own, so no name in the restore folder is ever touched.
	pd, err := makeProbeDir(root, dir)
	if err != nil {
		return false
	}
	defer root.Remove(pd) // only once empty: anything else put there stays
	a, f, err := createRestoreTemp(root, filepath.ToSlash(pd), 0o600)
	if err != nil {
		return false
	}
	f.Close()
	defer root.Remove(a)
	// The target has a short name and the temporary file a long one, as in a
	// restore: on FAT and exFAT the file's ID follows its directory entry, and
	// a name of another length takes another entry.
	var rnd [3]byte
	rand.Read(rnd[:])
	b := filepath.Join(pd, ".i"+hex.EncodeToString(rnd[:]))
	g, err := root.OpenFile(b, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	g.Close()
	mine, err := root.Lstat(b)
	if err != nil {
		return false
	}
	defer func() { removeIfSame(root, b, mine) }()
	before, err := root.Lstat(a)
	if err != nil {
		return false
	}
	beforeProbeRename(b)
	// The probe replaces only its own file: if anything else has taken the
	// name since, it is left as it is and the answer is no.
	if now, err := root.Lstat(b); err != nil || !sameItem(mine, now) {
		return false
	}
	if err := root.Rename(a, b); err != nil {
		return false
	}
	after, err := root.Lstat(b)
	if err != nil {
		return false
	}
	mine = after
	return publishedSameFile(before, after)
}

// makeProbeDir makes a new, private folder in dir (a slash path in the
// restore folder) for a drive probe to work in, and returns its path. The
// probe removes what it made there by name, then the folder, which goes only
// if nothing else was put in it.
func makeProbeDir(root *os.Root, dir string) (string, error) {
	for i := 0; i < 100; i++ {
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		p := filepath.Join(filepath.FromSlash(dir), ".ebs-probe-"+hex.EncodeToString(b[:]))
		err := root.Mkdir(p, 0o700)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return p, err
	}
	return "", fmt.Errorf("could not make a folder for a drive check in %s", dir)
}

// removeIfSame removes name only if it still holds the item info describes.
func removeIfSame(root *os.Root, name string, info os.FileInfo) {
	if now, err := root.Lstat(name); err == nil && sameItem(info, now) {
		root.Remove(name)
	}
}

// contentSum hashes what is written through it.
type contentSum struct {
	w io.Writer
	h hash.Hash
}

func newContentSum(w io.Writer) *contentSum {
	h := sha256.New()
	return &contentSum{w: io.MultiWriter(w, h), h: h}
}

func (c *contentSum) Write(p []byte) (int, error) { return c.w.Write(p) }

// checkPublished confirms the name holds the file that was written. wfi is the
// file as written; sum is set only on a drive whose IDs change on rename.
// With dropOwnerRead (a saved mode without owner read, kept readable for this
// check), owner read is taken off the very file that passed the check,
// through the handle that read it.
func checkPublished(root *os.Root, name string, wfi os.FileInfo, sum *contentSum, dropOwnerRead bool) error {
	replaced := fmt.Errorf("it was replaced by something else while the restore ran")
	now, err := root.Lstat(name)
	if err != nil {
		return replaced
	}
	if sum == nil {
		if !publishedSameFile(now, wfi) {
			return replaced
		}
		return nil
	}
	if !now.Mode().IsRegular() || now.Size() != wfi.Size() {
		return replaced
	}
	f, got, ok := openHashed(root, name)
	if !ok {
		return replaced
	}
	defer f.Close()
	if string(got) != string(sum.h.Sum(nil)) {
		return replaced
	}
	if dropOwnerRead {
		beforeDropOwnerRead()
		fi, err := f.Stat()
		if err == nil {
			err = f.Chmod(fi.Mode() &^ 0o400)
		}
		if err != nil {
			return fmt.Errorf("the file is in place, but its permissions could not be set: %w", err)
		}
	}
	return nil
}

// openHashed reads the regular file at name and returns it, still open, with
// its SHA-256. It is opened
// without waiting (a FIFO swapped in would block a plain open) and never
// through a link; anything that is not a regular file, or cannot be read, gives
// ok false.
func openHashed(root *os.Root, name string) (*os.File, []byte, bool) {
	f, err := root.OpenFile(filepath.Clean(name), os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, nil, false
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil && !errors.Is(err, io.EOF) {
		f.Close()
		return nil, nil, false
	}
	return f, h.Sum(nil), true
}

// hashFile is openHashed for a caller that needs only the hash.
func hashFile(root *os.Root, name string) ([]byte, bool) {
	f, sum, ok := openHashed(root, name)
	if ok {
		f.Close()
	}
	return sum, ok
}
