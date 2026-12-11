package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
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

// idsSurviveRename reports, once per restore, whether this drive keeps a
// file's ID through a rename. When it cannot tell, it says no.
func (r *RestoreResult) idsSurviveRename(root *os.Root) bool {
	if r.idsKnown {
		return r.idsStable
	}
	r.idsKnown = true
	// The way a file is put in place over an existing name: rename one file
	// over another and see whether it kept its ID.
	a, f, err := createRestoreTemp(root, ".", 0o600)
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
	b := ".i" + hex.EncodeToString(rnd[:])
	g, err := root.OpenFile(b, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	g.Close()
	defer root.Remove(b)
	before, err := root.Lstat(a)
	if err != nil {
		return false
	}
	if err := root.Rename(a, b); err != nil {
		return false
	}
	after, err := root.Lstat(b)
	if err != nil {
		return false
	}
	r.idsStable = publishedSameFile(before, after)
	return r.idsStable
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
func checkPublished(root *os.Root, name string, wfi os.FileInfo, sum *contentSum) error {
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
	f, err := root.Open(filepath.Clean(name))
	if err != nil {
		return replaced
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil && !errors.Is(err, io.EOF) {
		return replaced
	}
	if string(h.Sum(nil)) != string(sum.h.Sum(nil)) {
		return replaced
	}
	return nil
}
