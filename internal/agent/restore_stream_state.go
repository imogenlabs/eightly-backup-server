package agent

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"unicode/utf8"
)

// restoreStreamState holds bounded-memory tracking state for streaming restores
// (format-4 sealed and unsealed) without keeping per-file published maps in
// RestoreResult.
type restoreStreamState struct {
	leaders         *diskStatMap
	isLeader        func(rel string) bool
	isFollow        bool
	forEachFollower func(lead string, fn func(other string) error) error
	beforeHas       func(rel string) bool
}

func (r *RestoreResult) noteStreamInfo(root *os.Root, name string, fi os.FileInfo) {
	if r.stream == nil || r.stream.leaders == nil || r.stream.isLeader == nil {
		return
	}
	rel := filepath.ToSlash(name)
	if r.stream.isLeader(rel) {
		_ = r.stream.leaders.Put(rel, root, name, fi)
	}
}

func (r *RestoreResult) publishedStreamFile(root *os.Root, name string, cur os.FileInfo) (os.FileInfo, bool) {
	if r.stream == nil || r.stream.leaders == nil {
		return nil, false
	}
	rec, fi, ok, gerr := r.stream.leaders.Get(filepath.ToSlash(name))
	if gerr != nil || !ok {
		return nil, false
	}
	if fi != nil {
		if sameItem(fi, cur) {
			return fi, true
		}
		return nil, false
	}
	if rec.matches(root, name, cur) {
		return cur, true
	}
	return nil, false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// folderFoldsPair reports whether dir (inside root, or its nearest existing
// ancestor) treats two distinct base names a and b as the same directory entry.
// This catches case-sensitive filesystems that still normalize Unicode (such as
// HFS+ case-sensitive folding NFC "caf\u00e9" and NFD "cafe\u0301") when
// folderFoldsCase returned false.
func folderFoldsPair(root *os.Root, dir, baseA, baseB string) bool {
	for {
		if fi, err := root.Lstat(filepath.FromSlash(dir)); err == nil && fi.IsDir() {
			break
		}
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	prefix := ".ebs-fold-" + hex.EncodeToString(b[:]) + "-"

	probeA, probeB := baseA, baseB
	if len(prefix)+len(probeA) > 240 || len(prefix)+len(probeB) > 240 {
		// Fall back to canonical NFC vs NFD probe if the names themselves are near 255 bytes.
		probeA = "caf\u00e9"
		probeB = "cafe\u0301"
	}
	nameA := filepath.Join(filepath.FromSlash(dir), prefix+probeA)
	nameB := filepath.Join(filepath.FromSlash(dir), prefix+probeB)
	f, err := root.OpenFile(nameA, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Unknown: fail closed so two folding names cannot overwrite each other.
		return true
	}
	f.Close()
	defer root.Remove(nameA)
	_, err = root.Lstat(nameB)
	return err == nil
}
