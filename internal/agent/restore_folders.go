package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// caseInsensitive reports whether dest's file system treats names that differ
// only in case as the same name (macOS and Windows by default).
func caseInsensitive(root *os.Root) bool { return folderFoldsCase(root, ".") }

// folderFoldsCase reports whether names in dir (inside root) that differ only
// in case are one name. Case can be ignored per folder (Linux casefold), and
// a new folder takes the setting of the one it is made in, so a folder the
// restore has yet to make is probed through its nearest existing parent.
func folderFoldsCase(root *os.Root, dir string) bool {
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
	rand.Read(b[:])
	name := filepath.Join(filepath.FromSlash(dir), ".ebs-case-"+hex.EncodeToString(b[:]))
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Unknown: assumed to ignore case, so two names that fold together
		// are refused rather than risk one replacing the other.
		return true
	}
	f.Close()
	defer root.Remove(name)
	_, err = root.Lstat(filepath.Join(filepath.Dir(name), strings.ToUpper(filepath.Base(name))))
	return err == nil
}

// checkCollisions refuses, before anything is written, a backup holding two
// names in one folder that the destination folder treats as the same, so
// neither replaces or merges into the other. Only folders that would receive
// such a pair are probed.
func checkCollisions(root *os.Root, p *restorePlan) error {
	probed := map[string]bool{}
	for _, c := range findCaseFoldClashes(p) {
		folds, ok := probed[c.dir]
		if !ok {
			folds = folderFoldsCase(root, c.dir)
			probed[c.dir] = folds
		}
		if folds {
			return fmt.Errorf("refusing to restore: %q and %q are the same name in that folder on this file system; restore onto one that tells them apart", c.first, c.second)
		}
	}
	return nil
}

// precheck looks at everything the restore would make before anything is
// written. A folder where the backup has a file or link, or the reverse, is
// refused even with overwrite (a folder is never removed); anything else
// already there is refused unless overwrite.
func precheck(root *os.Root, p *restorePlan, dest string, overwrite bool) error {
	names := make([]string, 0, len(p.kinds))
	for name := range p.kinds {
		names = append(names, name)
	}
	names = sortedByDepth(names)
	var existing []string
	for _, name := range names {
		fi, err := root.Lstat(filepath.FromSlash(name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("refusing to restore %s: %w", name, err)
		}
		if p.before == nil {
			p.before = map[string]os.FileInfo{}
		}
		p.before[name] = fi
		want := p.kinds[name]
		switch {
		case want == kindDir && fi.IsDir():
		case want == kindDir:
			return fmt.Errorf("refusing to restore: %s in %s is a file or link, and the backup has a folder there", name, dest)
		case fi.IsDir():
			return fmt.Errorf("refusing to restore: %s in %s is a folder, and the backup has a %s there", name, dest, kindName(want))
		default:
			existing = append(existing, name)
		}
	}
	if len(existing) > 0 && !overwrite {
		first := existing
		if len(first) > 3 {
			first = first[:3]
		}
		return fmt.Errorf("refusing to restore: %d item(s) already exist in %s (%s); restore into an empty folder, or pass -overwrite to replace them",
			len(existing), dest, strings.Join(first, ", "))
	}
	return nil
}

// makeFolders makes each missing folder, parents first, and returns those it
// made: private when the backup kept its permissions (they are applied last),
// 0755 otherwise, so the umask and any default ACL apply as they always did.
func makeFolders(root *os.Root, dirs []string, kept func(string) bool, res *RestoreResult) ([]string, error) {
	var created []string
	for _, d := range dirs {
		name := filepath.FromSlash(d)
		var err error
		switch {
		case !kept(d):
			err = root.Mkdir(name, 0o755)
		case runtime.GOOS == "windows":
			err = makeWinFolder(root, d, res)
		default:
			err = root.Mkdir(name, 0o700)
		}
		if err == nil {
			created = append(created, d)
			res.note(root, name)
			continue
		}
		if !errors.Is(err, fs.ErrExist) {
			return created, err
		}
		// Two folders in the backup that this file system sees as one (a
		// case-insensitive folder) would merge: refused.
		if res.clashes(root, name) {
			return created, fmt.Errorf("%s: %w", d, errSameName)
		}
		if fi, lerr := root.Lstat(filepath.FromSlash(d)); lerr != nil || !fi.IsDir() {
			return created, fmt.Errorf("%s changed while the restore ran", d)
		}
	}
	return created, nil
}

// finishFolders gives the folders this restore made their kept permissions,
// owner, attributes and times, deepest first. Folders that were already there
// are left exactly as they are.
func finishFolders(root *os.Root, created []string, meta map[string]metaEntry, pol metaPolicy, res *RestoreResult) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for i := len(created) - 1; i >= 0; i-- {
		d := created[i]
		e, has := meta[d]
		has = has && e.Kind == kindDir
		if has {
			res.countWinWithheld(&e, pol)
			if winKept(&e, pol) {
				keep(wrap(d, finishWinFolder(root, d, e, pol, res)))
				continue
			}
		}
		f, err := root.Open(filepath.FromSlash(d))
		if err != nil {
			keep(fmt.Errorf("%s: %w", d, err))
			continue
		}
		if fi, serr := f.Stat(); serr != nil || !fi.IsDir() {
			f.Close()
			keep(fmt.Errorf("%s changed while the restore ran", d))
			continue
		}
		if has {
			_, _, err := applyMeta(f, e, pol, res)
			keep(wrap(d, err))
		}
		f.Close()
		if has && e.MTime != 0 {
			t := time.Unix(0, e.MTime)
			keep(wrap(d, root.Chtimes(filepath.FromSlash(d), t, t)))
		}
	}
	return firstErr
}
