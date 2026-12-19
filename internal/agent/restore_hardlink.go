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

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Hard links on restore. A name the backup marked as another name of the same
// file ("h") is restored as a hard link of the first name, once the first name
// is in place. Every name still has its own index, so the link is made only
// when the two indexes match; otherwise the name is a separate file.

// planHardLinks checks every "h" in the metadata before anything is written
// and works out each name's first name. A name must point at a file that has
// an index in this backup, never at itself, a folder, a link or a path outside
// the backup, and a chain must end (a loop is refused).
func (p *restorePlan) planHardLinks(meta map[string]metaEntry) error {
	resolved := map[string]string{} // name -> its first name, once known
	for _, e := range meta {
		if e.Hard == "" {
			continue
		}
		if p.kinds[e.Path] != kindFile {
			return fmt.Errorf("%q is a hard link but has no contents in the backup", e.Path)
		}
		lead, err := p.resolveLeader(e, meta, resolved)
		if err != nil {
			return err
		}
		if p.leaderOf == nil {
			p.leaderOf = map[string]string{}
			p.groups = map[string][]string{}
		}
		p.leaderOf[e.Path] = lead
		p.groups[lead] = append(p.groups[lead], e.Path)
	}
	return nil
}

// resolveLeader follows e's chain of "h" to the first name. Each name on the
// way is remembered in resolved, so a long chain is walked once in all. A name
// that is not a file with an index, or a loop, is refused.
func (p *restorePlan) resolveLeader(e metaEntry, meta map[string]metaEntry, resolved map[string]string) (string, error) {
	var path []string
	seen := map[string]bool{e.Path: true}
	cur := e
	lead := ""
	for {
		if l, ok := resolved[cur.Path]; ok {
			lead = l
			break
		}
		path = append(path, cur.Path)
		if cur.Hard == "" {
			lead = cur.Path
			break
		}
		next, ok := meta[cur.Hard]
		if !ok || next.Kind != kindFile || p.kinds[next.Path] != kindFile {
			return "", fmt.Errorf("%q is a hard link to %q, which is not a file in the backup", e.Path, cur.Hard)
		}
		if seen[next.Path] {
			return "", fmt.Errorf("%q is a hard link in a loop", e.Path)
		}
		seen[next.Path] = true
		cur = next
	}
	for _, n := range path {
		resolved[n] = lead
	}
	return lead, nil
}

// sameGroup reports whether two backup paths are names of one file.
func (r *RestoreResult) sameGroup(a, b string) bool {
	for lead, names := range r.groups {
		in := func(x string) bool {
			if x == lead {
				return true
			}
			for _, n := range names {
				if n == x {
					return true
				}
			}
			return false
		}
		if in(a) && in(b) {
			return true
		}
	}
	return false
}

// othersAreFollowers reports whether every other name of the open file (it has
// links names in all) is a name this restore will link to it: an earlier
// restore left this file linked, and writing into it keeps those names right.
// It counts distinct directory entries (a folder and its alias are one
// entry): two planned names that reach one entry, or one that is the leader's
// own entry, are refused, so a name outside the plan is never missed. Any
// other name, in or out of the restore folder, is refused.
func (r *RestoreResult) othersAreFollowers(root *os.Root, name string, fi os.FileInfo, links uint64) bool {
	type entry struct {
		dir  os.FileInfo
		base string
	}
	entryOf := func(p string) (entry, bool) {
		dir, err := root.Stat(filepath.Dir(p)) // follows an alias folder
		if err != nil {
			return entry{}, false
		}
		return entry{dir, filepath.Base(p)}, true
	}
	same := func(a, b entry) bool { return a.base == b.base && os.SameFile(a.dir, b.dir) }
	seen := map[string][]entry{} // by name, so a large group is not compared pairwise
	lead, ok := entryOf(name)
	if !ok {
		return false
	}
	seen[lead.base] = append(seen[lead.base], lead)
	count := uint64(0)
	checkOther := func(other string) bool {
		// Only a name that was there when the restore started counts: one linked
		// in meanwhile is not part of what was checked.
		if r.stream != nil && r.stream.beforeHas != nil {
			if !r.stream.beforeHas(other) {
				return true
			}
		} else if r.before != nil && r.before[other] == nil {
			return true
		}
		p := filepath.FromSlash(other)
		ofi, err := root.Lstat(p)
		if err != nil || !os.SameFile(ofi, fi) {
			return true
		}
		en, ok := entryOf(p)
		if !ok {
			return false
		}
		for _, s := range seen[en.base] {
			if same(s, en) {
				return false // two names reach one entry: they cannot be told apart
			}
		}
		seen[en.base] = append(seen[en.base], en)
		count++
		return true
	}
	if r.stream != nil && r.stream.forEachFollower != nil {
		failed := false
		if err := r.stream.forEachFollower(filepath.ToSlash(name), func(other string) error {
			if !checkOther(other) {
				failed = true
				return errStopIter
			}
			return nil
		}); err != nil && !errors.Is(err, errStopIter) {
			return false
		}
		if failed {
			return false
		}
		return count > 0 && count == links-1
	}
	for _, other := range r.groups[filepath.ToSlash(name)] {
		if !checkOther(other) {
			return false
		}
	}
	return count > 0 && count == links-1
}

var errStopIter = errors.New("stop iteration")

// inPlaceUnsafe reports whether an existing file that has several names must
// not be written into: when a name of the same group has a different index,
// writing the first name would change that name's contents under it. The
// first name is then put in place as a new file, and the other names are
// restored from their own indexes.
func (r *RestoreResult) inPlaceUnsafe(root *os.Root, rel, name string, entries []chunkfmt.DynamicEntry) (bool, error) {
	_, follower := r.followerOf[rel]
	if r.stream != nil && r.stream.isFollow {
		follower = true
	}
	isLeader := len(r.groups[rel]) > 0 || (r.stream != nil && r.stream.isLeader != nil && r.stream.isLeader(rel))
	if !isLeader && !follower {
		return false, nil
	}
	// Never a blocking open: something else (a FIFO) may have taken the name
	// since the restore looked.
	f, err := root.OpenFile(name, os.O_RDONLY|noFollow, 0)
	if err != nil {
		// Reading is refused for a file such as mode 0200; writeInPlace opens
		// it for writing, so the link count is read the same way.
		if f, err = root.OpenFile(name, os.O_WRONLY|noFollow, 0); err != nil {
			return true, nil // cannot tell how many names it has: a new file is the safe way
		}
	}
	if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
		f.Close()
		return true, nil // not a regular file now: never written into
	}
	n, err := linkCount(f)
	f.Close()
	if err != nil {
		return true, nil
	}
	if n <= 1 {
		return false, nil
	}
	if follower {
		// A name restored on its own (its index differs, or it could not be
		// linked) must not be written through a file that has other names.
		return true, nil
	}
	if r.sameAsLeader == nil {
		return true, nil
	}
	ok, err := r.sameAsLeader(rel, entries)
	if err != nil {
		return false, err // a failed download stops the restore; nothing is replaced on a guess
	}
	return !ok, nil
}

// removeTemp removes a temporary name made for a link. One that cannot be
// removed is another name for the file, so it is reported at the end.
func (r *RestoreResult) removeTemp(root *os.Root, tmp string) {
	if err := root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.leftTemps = append(r.leftTemps, filepath.ToSlash(tmp))
	}
}

// publishedFile returns the record of the regular file this restore put at
// name, if it is still the same one.
func (r *RestoreResult) publishedFile(root *os.Root, name string) (os.FileInfo, bool) {
	cur, err := root.Lstat(name)
	if err != nil || !cur.Mode().IsRegular() {
		return nil, false
	}
	if r.stream != nil {
		return r.publishedStreamFile(root, name, cur)
	}
	base := filepath.Base(name)
	for _, p := range r.published[filepath.Dir(name)][foldName(base)] {
		if p.name == base && sameItem(p.fi, cur) {
			return p.fi, true
		}
	}
	return nil, false
}

// rootLink makes the second name; tests replace it to stand in for a file
// system without hard links, or to swap a file at the worst moment.
var rootLink = func(root *os.Root, oldname, newname string) error { return root.Link(oldname, newname) }

func sameChunks(a, b []chunkfmt.DynamicEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// restoreFollower restores rel, a later name of the file whose first name is
// lead. It returns the bytes written (none for a link) and whether a hard link
// was made.
func restoreFollower(root *os.Root, rel, lead string, before os.FileInfo, own, leadIdx []chunkfmt.DynamicEntry, haveLead bool, fetch func(string) ([]byte, error), ownMe, leadMe *metaEntry, pol metaPolicy, overwrite bool, res *RestoreResult) (int64, bool, error) {
	if !haveLead || !sameChunks(own, leadIdx) {
		// Not the same contents as the first name: its own file, its own metadata.
		n, err := writeRestoredFileFrom(root, rel, before, own, fetch, ownMe, pol, overwrite, res)
		return n, false, err
	}
	err := linkToLeader(root, rel, lead, before, overwrite, res)
	switch {
	case err == nil:
		return 0, true, nil
	case errors.Is(err, errNoHardLink):
		// The file system or volume cannot link these two names: a separate
		// file with the first name's metadata, counted.
		res.Unlinked++
		res.leftOff(LeftHardLinks, rel)
		// The leader's metadata, under this name, so what is left off is
		// reported for this name.
		me := leadMe
		if leadMe != nil {
			c := *leadMe
			c.Path = rel
			me = &c
		}
		n, werr := writeRestoredFileFrom(root, rel, before, own, fetch, me, pol, overwrite, res)
		return n, false, werr
	}
	return 0, false, err
}

func restoreFollowerStream(root *os.Root, rel, lead string, before os.FileInfo, sameContent bool, writeBody func(io.Writer) (int64, error), ownMe, leadMe *metaEntry, pol metaPolicy, overwrite bool, res *RestoreResult) (int64, bool, error) {
	if !sameContent {
		n, err := writeRestoredFileStream(root, rel, before, nil, writeBody, ownMe, pol, overwrite, res)
		return n, false, err
	}
	err := linkToLeader(root, rel, lead, before, overwrite, res)
	switch {
	case err == nil:
		return 0, true, nil
	case errors.Is(err, errNoHardLink):
		res.Unlinked++
		res.leftOff(LeftHardLinks, rel)
		me := leadMe
		if leadMe != nil {
			c := *leadMe
			c.Path = rel
			me = &c
		}
		n, werr := writeRestoredFileStream(root, rel, before, nil, writeBody, me, pol, overwrite, res)
		return n, false, werr
	}
	return 0, false, err
}

var errNoHardLink = errors.New("these two names cannot be hard links here")

// linkToLeader makes rel a hard link of lead. The first name must be the file
// this restore published, never something that was in the folder already, and
// the new name is checked against it after the link: if the first name was
// swapped in between, the new name is removed and the restore stops.
func linkToLeader(root *os.Root, rel, lead string, before os.FileInfo, overwrite bool, res *RestoreResult) error {
	name, leadName := filepath.FromSlash(rel), filepath.FromSlash(lead)
	want, ok := res.publishedFile(root, leadName)
	if !ok {
		return fmt.Errorf("%s, its first name, is not the file this restore put there; nothing was linked", lead)
	}
	replacing := overwrite && before != nil
	if replacing {
		now, err := root.Lstat(name)
		if err == nil && os.SameFile(now, want) {
			res.note(root, name) // an earlier restore linked it, and the first name was written in place
			return nil
		}
		if err != nil || !sameItem(before, now) {
			return fmt.Errorf("it changed while the restore ran, and was left as it is")
		}
		if res.clashes(root, name) {
			return errSameName
		}
	}
	target := name
	if replacing {
		var b [8]byte
		rand.Read(b[:])
		target = filepath.Join(filepath.Dir(name), ".ebs-restore-"+hex.EncodeToString(b[:]))
	}
	if err := rootLink(root, leadName, target); err != nil {
		switch {
		case errors.Is(err, fs.ErrExist):
			return fmt.Errorf("something appeared at this name while the restore ran, and was left as it is")
		case linkUnsupported(err) || crossDevice(err):
			return errNoHardLink
		}
		return err
	}
	got, err := root.Lstat(target)
	if err != nil || !os.SameFile(got, want) {
		res.removeTemp(root, target)
		return fmt.Errorf("its first name %s changed while the restore ran; the new name was removed and the restore stopped", lead)
	}
	if replacing {
		now, err := root.Lstat(name)
		switch {
		case err == nil && os.SameFile(now, want):
			res.removeTemp(root, target) // already a name of this file: nothing to replace
		case err != nil || !sameItem(before, now):
			res.removeTemp(root, target)
			return fmt.Errorf("it changed while the restore ran, and was left as it is")
		default:
			if err := root.Rename(target, name); err != nil {
				res.removeTemp(root, target)
				return err
			}
		}
	}
	res.note(root, name)
	return nil
}
