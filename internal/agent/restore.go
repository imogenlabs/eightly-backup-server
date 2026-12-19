package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type RestoreResult struct {
	Files        int   `json:"files"`
	BytesWritten int64 `json:"bytes_written"`
	Links        int   `json:"links"`
	Folders      int   `json:"folders"`
	// HasMetadata says the backup kept folders, links and permissions (agents
	// from v0.2.0); Verified that the restore could prove they are genuine.
	HasMetadata bool `json:"has_metadata"`
	Verified    bool `json:"metadata_verified"`
	// What could not be put back: links on Windows, and extended attributes
	// the file system or this user cannot set. WithheldAttrs counts those left
	// off on purpose: from an unverified backup, from another system, a
	// security label, or by an -ignore flag.
	SkippedLinks  int `json:"skipped_links,omitempty"`
	SkippedAttrs  int `json:"skipped_attrs,omitempty"`
	WithheldAttrs int `json:"withheld_attrs,omitempty"`
	// Windows items given their attributes and creation time, given their
	// owner and access list too, and items whose owner and access list were
	// left off.
	WinAttrs    int `json:"win_attrs,omitempty"`
	WinPerms    int `json:"win_perms,omitempty"`
	WinWithheld int `json:"win_withheld,omitempty"`
	// ReadOnlyNotRestored lists files whose read-only attribute was cleared
	// for a replacement that then failed, and could not be set again.
	ReadOnlyNotRestored []string `json:"read_only_not_restored,omitempty"`
	// HardLinks counts names restored as hard links of another name; Unlinked
	// those that had to be separate files because the file system could not
	// link them.
	HardLinks int `json:"hard_links,omitempty"`
	Unlinked  int `json:"unlinked_names,omitempty"`
	// ACLsLeftOff lists the items whose saved macOS access list could not be
	// read back on this Mac, so it was left off.
	ACLsLeftOff []string `json:"acls_left_off,omitempty"`
	// LeftOff counts, by kind (see leftoff.go), the items the restore left
	// something off, and LeftOffPaths names up to MaxLeftOffPaths of each.
	LeftOff      map[string]int      `json:"left_off,omitempty"`
	LeftOffPaths map[string][]string `json:"left_off_paths,omitempty"`
	// The backup restored: its id and time.
	BackupID   string `json:"backup_id,omitempty"`
	BackupTime string `json:"backup_time,omitempty"`

	// published is what this restore put in each folder, so that with
	// -overwrite a second backup name the file system treats as the same as
	// the first (a case-insensitive folder) is caught instead of replacing it.
	published  map[string]map[string][]publishedItem // folder -> folded name
	winFolders map[string]fileID                     // identity at creation, checked before applying metadata
	winPrivate map[string]bool                       // folders made owner-only: their saved access list goes back
	// groups maps a hard-linked file's first name to its other names.
	groups     map[string][]string
	idsByDir   map[string]bool        // see idsSurviveRename
	followerOf map[string]string      // a later name -> the first name of its file
	before     map[string]os.FileInfo // what each name held when the restore started
	// sameAsLeader says whether every other name of a hard-linked file has the
	// leader's index (set by Restore).
	sameAsLeader func(lead string, leadIdx []chunkfmt.DynamicEntry) (bool, error)
	// leftTemps lists temporary names that could not be removed after their
	// file was put in place.
	leftTemps []string
	// stream holds bounded-memory tracking state for format-4 streaming restores.
	stream *restoreStreamState
}

type publishedItem struct {
	name string
	fi   os.FileInfo
}

func (r *RestoreResult) note(root *os.Root, name string) {
	fi, err := root.Lstat(name)
	if err != nil {
		return
	}
	r.noteInfo(root, name, fi)
}

// noteInfo records fi as what this restore put at name.
func (r *RestoreResult) noteInfo(root *os.Root, name string, fi os.FileInfo) {
	if r.stream != nil {
		r.noteStreamInfo(root, name, fi)
		return
	}
	if r.published == nil {
		r.published = map[string]map[string][]publishedItem{}
	}
	dir, base := filepath.Dir(name), filepath.Base(name)
	if r.published[dir] == nil {
		r.published[dir] = map[string][]publishedItem{}
	}
	key := foldName(base)
	r.published[dir][key] = append(r.published[dir][key], publishedItem{base, fi})
}

// clashes reports whether name already holds something this restore put
// there under another name.
func (r *RestoreResult) clashes(root *os.Root, name string) bool {
	if r.stream != nil {
		return false
	}
	fi, err := root.Lstat(name)
	if err != nil {
		return false
	}
	// Only a different name that folds to the same one counts: two names
	// already hard-linked to one file are not a clash.
	base := filepath.Base(name)
	for _, p := range r.published[filepath.Dir(name)][foldName(base)] {
		if p.name != base && os.SameFile(fi, p.fi) && !r.sameGroup(path.Join(filepath.ToSlash(filepath.Dir(name)), p.name), filepath.ToSlash(name)) {
			return true
		}
	}
	return false
}

// newRestoreClient builds the EBS client used by Restore. It is a package
// variable so tests can drive the real Restore flow against an httptest server
// without TLS pinning; production always uses newClient.
var newRestoreClient = newClient

func encodeDynamicIndex(entries []chunkfmt.DynamicEntry) ([]byte, error) {
	var buf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&buf, entries); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Restore downloads a snapshot from the EBS server and rebuilds it under dest:
// files, folders, symbolic links, and each item's permissions, owner, times
// and extended attributes when the backup kept them. backupID + timestamp
// identify the snapshot; pass an empty timestamp to restore the latest.
//
// Every change on disk goes through os.Root opened on dest, so nothing, a link
// planted in dest included, can make it write or change anything outside dest.
// Nothing already in dest is written over unless cfg.Overwrite is set.
func Restore(cfg Config, timestamp, dest string, log func(string)) (res *RestoreResult, err error) {
	return RestoreWithOptions(cfg, RestoreOptions{Timestamp: timestamp, Dest: dest}, log)
}

func restorePrepared(cfg Config, client *client, id string, prep *preparedRestore, dest string, log func(string)) (res *RestoreResult, err error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	timestamp := prep.timestamp
	verified, files, hdr, meta, plan := prep.verified, prep.files, prep.hdr, prep.meta, prep.plan

	result := &RestoreResult{HasMetadata: meta != nil, Verified: verified, BackupID: id, BackupTime: timestamp}
	// Reported whether the restore finishes or stops part-way.
	defer func() {
		if len(result.ACLsLeftOff) > 0 {
			logf("%d saved access lists could not be read back on this Mac and were left off, so these items are more open than they were: %s", len(result.ACLsLeftOff), strings.Join(result.ACLsLeftOff, ", "))
		}
		if len(result.ReadOnlyNotRestored) > 0 {
			logf("the replacement failed and read-only could not be put back on: %s", strings.Join(result.ReadOnlyNotRestored, ", "))
		}
		if len(result.leftTemps) > 0 {
			logf("these temporary names could not be removed after their files were restored; each is a second name for the file beside it, safe to delete: %s", strings.Join(result.leftTemps, ", "))
		}
		// A restore that stops part-way still says what it wrote and left off.
		if err != nil {
			res = result
		}
	}()
	pol := newMetaPolicy(cfg, verified, hdr)
	if pol.winSD {
		if err := winEnableRestorePrivilege(); err != nil {
			pol = winNoRestoreRight(pol, err)
		}
	}
	winRestoreNotes(meta, pol, logf)
	// What root and the key can bring back here: access lists and file
	// capabilities exist only on Linux, and only from a Linux backup.
	privileged := "owners and setuid and setgid bits"
	if runtime.GOOS == "linux" && hdr.OS == "linux" {
		privileged = "owners, setuid and setgid bits, access lists and file capabilities"
	}
	if runtime.GOOS == "darwin" && hdr.OS == "darwin" {
		privileged = "owners, setuid and setgid bits and access lists"
	}
	if meta != nil && !verified && runtime.GOOS != "windows" {
		how := "pass -keyfile with the datastore's recovery key"
		if !isRoot() {
			how += " and run the restore as root"
		}
		logf("the backup's permissions could not be verified (no -keyfile): %s are not restored; %s to restore them", privileged, how)
	}
	if meta != nil && verified && !isRoot() && !cfg.IgnoreOwnership && runtime.GOOS != "windows" {
		logf("not running as root: %s are not restored; run the restore as root to restore them", privileged)
	}
	if meta != nil && hdr.OS != "" && hdr.OS != runtime.GOOS && runtime.GOOS != "windows" {
		logf("this backup was made on %s: its access lists and extended attributes only mean something there, so they are not restored here", hdr.OS)
	}

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	// precheck records what every name holds, folder times included, before
	// the case probe below writes into any folder.
	if err := precheck(root, plan, dest, cfg.Overwrite); err != nil {
		return nil, err
	}
	if err := probeWinLists(root, plan, meta, pol); err != nil {
		return nil, err
	}
	if err := checkCollisions(root, plan); err != nil {
		return nil, err
	}
	// 3: a restore that must never replace anything needs hard links; find
	// out before anything is written.
	if !cfg.Overwrite && len(files) > 0 {
		if err := canAddWithoutReplacing(root); err != nil {
			return nil, fmt.Errorf("refusing to restore: this file system cannot add a file without a chance of replacing one (%v); restore into an empty folder and pass -overwrite", err)
		}
	}

	// A folder whose permissions the backup kept is made private and given
	// them last, deepest first, even when the restore stops part-way, so
	// nothing is readable meanwhile. Any other folder is made as restores
	// always made them (0755, less the umask, with any default ACL).
	kept := func(d string) bool {
		e, ok := meta[d]
		return ok && e.Kind == kindDir && ((pol.perms && e.Mode != nil) || winKept(&e, pol))
	}
	// As for files, a Windows folder is made owner-only only when its saved
	// access list will go on it; otherwise it gets the access a new folder
	// gets there.
	for _, d := range plan.dirs {
		if e, ok := meta[d]; ok && e.Kind == kindDir && winReplaces(&e, pol) {
			if result.winPrivate == nil {
				result.winPrivate = map[string]bool{}
			}
			result.winPrivate[d] = true
		}
	}
	created, err := makeFolders(root, plan.dirs, kept, result)
	finished := false
	defer func() {
		if !finished {
			if ferr := finishFolders(root, created, meta, pol, result); ferr != nil {
				logf("could not give every folder its permissions after the restore stopped (they stay private): %v", ferr)
			}
		}
	}()
	if err != nil {
		return nil, err
	}

	fetch := prep.fetch
	if fetch == nil {
		fetch = func(dig string) ([]byte, error) {
			return fetchVerifiedChunk(client, cfg.Datastore, dig)
		}
	}
	result.groups, result.followerOf, result.before = plan.groups, plan.leaderOf, plan.before
	// Each file's own index is read once. Names that are hard links of another
	// are restored after their first name, once it is in place.
	getIndex := prep.getIndex
	if getIndex == nil {
		getIndex = func(f restoreFile) ([]chunkfmt.DynamicEntry, error) {
			return getValidatedIndex(client, cfg.Datastore, "host", id, timestamp, f)
		}
	}
	// Before a leader is written into an existing file with several names,
	// every follower's index must be known to match (see inPlaceUnsafe).
	byRel := make(map[string]restoreFile, len(files))
	for _, f := range files {
		byRel[f.rel] = f
	}
	if prep.streamWriteFile != nil {
		result.sameAsLeader = func(lead string, _ []chunkfmt.DynamicEntry) (bool, error) {
			if prep.sameFileContent == nil {
				return false, nil
			}
			for _, name := range plan.groups[lead] {
				if !prep.sameFileContent(lead, name) {
					return false, nil
				}
			}
			return true, nil
		}
	} else {
		result.sameAsLeader = func(lead string, leadIdx []chunkfmt.DynamicEntry) (bool, error) {
			for _, name := range plan.groups[lead] {
				f, ok := byRel[name]
				if !ok {
					continue
				}
				idx, err := getIndex(f)
				if err != nil {
					return false, err
				}
				if !sameChunks(idx, leadIdx) {
					return false, nil
				}
			}
			return true, nil
		}
	}
	metaOf := func(rel string) *metaEntry {
		if e, ok := meta[rel]; ok && e.Kind == kindFile {
			return &e
		}
		return nil
	}
	leaderIdx := map[string][]chunkfmt.DynamicEntry{}
	var followers []restoreFile
	for _, f := range files {
		if plan.leaderOf[f.rel] != "" {
			followers = append(followers, f)
			continue
		}
		var (
			n   int64
			err error
		)
		if prep.streamWriteFile != nil {
			rel := f.rel
			n, err = writeRestoredFileStream(root, rel, plan.before[rel], nil, func(w io.Writer) (int64, error) {
				return prep.streamWriteFile(rel, w)
			}, metaOf(rel), pol, cfg.Overwrite, result)
		} else {
			var entries []chunkfmt.DynamicEntry
			entries, err = getIndex(f)
			if err != nil {
				return nil, err
			}
			n, err = writeRestoredFileFrom(root, f.rel, plan.before[f.rel], entries, fetch, metaOf(f.rel), pol, cfg.Overwrite, result)
			if err == nil && len(plan.groups[f.rel]) > 0 {
				leaderIdx[f.rel] = entries
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.rel, err)
		}
		result.BytesWritten += n
		result.Files++
		logf("restored %s", f.rel)
	}
	for _, f := range followers {
		lead := plan.leaderOf[f.rel]
		var (
			n      int64
			linked bool
			err    error
		)
		if prep.streamWriteFile != nil {
			rel := f.rel
			same := prep.sameFileContent != nil && prep.sameFileContent(rel, lead)
			n, linked, err = restoreFollowerStream(root, rel, lead, plan.before[rel], same, func(w io.Writer) (int64, error) {
				return prep.streamWriteFile(rel, w)
			}, metaOf(rel), metaOf(lead), pol, cfg.Overwrite, result)
		} else {
			entries, gerr := getIndex(f)
			if gerr != nil {
				return nil, gerr
			}
			leadIdx, haveLead := leaderIdx[lead]
			n, linked, err = restoreFollower(root, f.rel, lead, plan.before[f.rel], entries, leadIdx, haveLead, fetch, metaOf(f.rel), metaOf(lead), pol, cfg.Overwrite, result)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.rel, err)
		}
		result.BytesWritten += n
		result.Files++
		if linked {
			result.HardLinks++
			logf("restored %s (a hard link to %s)", f.rel, lead)
		} else {
			logf("restored %s", f.rel)
		}
	}

	for _, p := range plan.links {
		if err := restoreLink(root, meta[p], plan.before[p], pol, cfg.Overwrite, result); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		result.Links++
	}
	finished = true
	if err := finishFolders(root, created, meta, pol, result); err != nil {
		return nil, err
	}
	// Folders that were already there are left as they were: adding files
	// changed their modification time, which is put back (deepest first).
	// That needs the folder's owner (or root), which a user writing into a
	// shared folder may not be: then it is reported, not a failed restore.
	var timeless []string
	for i := len(plan.dirs) - 1; i >= 0; i-- {
		d := plan.dirs[i]
		if fi := plan.before[d]; fi != nil && fi.IsDir() {
			// Only the same folder: one swapped in meanwhile keeps its own time.
			now, err := root.Lstat(filepath.FromSlash(d))
			if err != nil {
				timeless = append(timeless, d)
				continue
			}
			if !now.IsDir() || !os.SameFile(fi, now) {
				continue
			}
			if err := root.Chtimes(filepath.FromSlash(d), time.Time{}, fi.ModTime()); err != nil {
				timeless = append(timeless, d)
			}
		}
	}
	if len(timeless) > 0 {
		logf("could not put back the modification time of %d folder(s) that were already there (they belong to another user, or could not be read): %s", len(timeless), strings.Join(timeless, ", "))
	}
	result.Folders = len(created)
	result.SkippedLinks = plan.skippedLinks + hdr.SkippedLinks
	for _, p := range append(plan.skippedLinkPaths, hdr.SkippedLinkPaths...) {
		result.leftOff(LeftSymlinks, p)
	}
	var noAttrs []string
	for _, p := range hdr.NoAttrs {
		if validRestorePath(p) {
			noAttrs = append(noAttrs, p)
		}
	}
	if len(noAttrs) > 0 {
		logf("this backup did not keep extended attributes or access lists for %s (read through Docker, which does not pass them on)", strings.Join(noAttrs, ", "))
	}
	if result.SkippedLinks > 0 {
		logf("skipped %d symbolic links: Windows cannot create them without special rights", result.SkippedLinks)
	}
	winSummary(result, logf)
	if result.Unlinked > 0 {
		logf("%d names were hard links in the backup but this file system could not link them: each was restored as a separate file", result.Unlinked)
	}
	if result.SkippedAttrs > 0 {
		logf("%d extended attributes could not be restored: this file system or user cannot set them", result.SkippedAttrs)
	}
	if result.WithheldAttrs > 0 {
		logf("%d extended attributes were left off (access lists and system attributes need -keyfile and root, and a backup from the same kind of system; security labels belong to this system; or an -ignore flag)", result.WithheldAttrs)
	}
	return result, nil
}

// metaPolicy is what a restore may put back.
type metaPolicy struct {
	perms   bool // permission bits
	special bool // setuid and setgid
	owner   bool
	acls    bool
	xattrs  bool // ordinary extended attributes (user.* on Linux)
	system  bool // file capabilities (security.capability)
	// Windows: attributes and creation time of files and folders; their owner, group and
	// access list; and why the last were left off.
	winAttrs bool
	winSD    bool
	winWhy   string
	macACLs  bool // macOS access lists, from a macOS backup restored on a Mac
	keepACL  bool // a file written in place keeps the access list it has
}

// newMetaPolicy applies owners, setuid/setgid, access lists and system
// attributes only from a backup whose manifest was verified with the
// datastore's key, and only as root: from an unverified server they could hand
// a restore's files root powers. Extended attributes are applied only on the
// system they came from.
func newMetaPolicy(cfg Config, verified bool, h metaHeader) metaPolicy {
	if runtime.GOOS == "windows" {
		return newWinPolicy(cfg, verified, h, isRoot(), h.Machine != "" && h.Machine == machineID())
	}
	sameOS := h.OS == runtime.GOOS
	p := metaPolicy{
		perms: !cfg.IgnorePermissions,
		owner: verified && isRoot() && !cfg.IgnoreOwnership,
		// An access list names users and groups by number, which only mean
		// the same people when owners are restored too.
		acls:   verified && isRoot() && !cfg.IgnoreOwnership && sameOS && runtime.GOOS == "linux" && !cfg.IgnoreACLs,
		xattrs: sameOS && !cfg.IgnoreXattrs,
	}
	// Same rule as Linux access lists: the key, root, owners, the same system.
	p.macACLs = verified && isRoot() && !cfg.IgnoreOwnership && sameOS && runtime.GOOS == "darwin" && !cfg.IgnoreACLs
	p.special = p.perms && p.owner
	p.system = p.xattrs && p.owner
	return p
}

// Classes of extended attribute, by what applying one can do.
const (
	attrACL    = "acl"
	attrUser   = "user"
	attrSystem = "system"
	attrSkip   = "skip"
)

func attrClass(name string) string {
	if runtime.GOOS == "darwin" {
		return attrUser
	}
	switch {
	case name == "system.posix_acl_access" || name == "system.posix_acl_default":
		return attrACL
	case strings.HasPrefix(name, "user."):
		return attrUser
	case name == "security.capability":
		return attrSystem
	default:
		return attrSkip // security labels and trusted.* belong to this system, not the backup
	}
}

// aclGroupBits reads the owning group's real permission (0 to 7) from a POSIX
// access ACL as Linux stores it (system.posix_acl_access): its group entry,
// limited by the mask.
func aclGroupBits(v []byte) (uint32, bool) {
	if len(v) < 4 || (len(v)-4)%8 != 0 || binary.LittleEndian.Uint32(v) != 2 {
		return 0, false
	}
	group, mask, found := uint32(0), uint32(7), false
	for i := 4; i+8 <= len(v); i += 8 {
		perm := uint32(binary.LittleEndian.Uint16(v[i+2:])) & 7
		switch binary.LittleEndian.Uint16(v[i:]) {
		case 0x04: // the owning group
			group, found = perm, true
		case 0x10: // the mask
			mask = perm
		}
	}
	return group & mask, found
}

// fileMode is the mode applyMeta gives an item. When the item had an access
// list that is not being put back, its group bits are the list's ceiling, not
// the owning group's access, so they are lowered to the list's own group entry
// (none if it cannot be read), so the list's own group gets no more than it
// had. The group bits apply to the file's actual group, which without the
// key may not be the original one.
func fileMode(e metaEntry, pol metaPolicy, aclApplied bool) os.FileMode {
	m := *e.Mode
	if !pol.special {
		m &^= 0o6000
	}
	if acl, ok := e.Xattrs["system.posix_acl_access"]; ok && !aclApplied {
		g, ok := aclGroupBits(acl)
		if !ok {
			g = 0
		}
		m = m&^0o070 | g<<3
	}
	return goMode(m)
}

// applyMeta gives an open file or folder the owner, extended attributes and
// permissions the backup kept, through its handle, in that order (a chown
// clears setuid). File capabilities are applied after the contents are
// written (applyCapability), because writing clears them. It returns the mode
// it set, if any, so it can be set again after the data is written.
func applyMeta(f *os.File, e metaEntry, pol metaPolicy, res *RestoreResult) (os.FileMode, bool, error) {
	if pol.owner && e.UID != nil && e.GID != nil {
		if err := f.Chown(*e.UID, *e.GID); err != nil {
			return 0, false, fmt.Errorf("set the owner: %w", err)
		}
	} else if e.UID != nil && e.GID != nil && runtime.GOOS == "windows" {
		res.leftOff(LeftOwners, e.Path) // a Unix owner cannot be given here
	} else if e.UID != nil && e.GID != nil {
		// Left off only if the item really ended up with another owner: a
		// restore of one's own files without root changes nothing.
		if fi, err := f.Stat(); err == nil {
			if uid, gid, ok := fileOwner(fi); ok && (uid != *e.UID || gid != *e.GID) {
				res.leftOff(LeftOwners, e.Path)
			}
		}
	}
	if e.Mode != nil && (!pol.perms || (!pol.special && *e.Mode&0o6000 != 0)) {
		res.leftOff(LeftPermissions, e.Path)
	}
	aclApplied, defaultApplied := false, false
	names := make([]string, 0, len(e.Xattrs))
	for name := range e.Xattrs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		class := attrClass(name)
		switch {
		case class == attrSystem:
			continue // applyCapability
		case class == attrACL && pol.acls, class == attrUser && pol.xattrs:
		default:
			res.WithheldAttrs++
			if class == attrACL {
				res.leftOff(LeftAccessLists, e.Path)
			} else {
				res.leftOff(LeftAttributes, e.Path)
			}
			continue
		}
		if err := setXattr(f, name, e.Xattrs[name]); err != nil {
			// An access list that cannot be set stops the restore: the file
			// would come back open to people the list kept out.
			if class == attrACL {
				return 0, false, fmt.Errorf("could not set its access list (%v); pass -ignore-acls to restore without access lists", err)
			}
			res.SkippedAttrs++
			res.leftOff(LeftAttributes, e.Path)
			continue
		}
		switch name {
		case "system.posix_acl_access":
			aclApplied = true
		case "system.posix_acl_default":
			defaultApplied = true
		}
	}
	macApplied, err := applyMacACL(f, e, pol, res)
	if err != nil {
		return 0, false, err
	}
	// A macOS item whose list was read but not applied (or had none) loses any
	// list it took from its folder, so it is no more open than it was. This
	// does not depend on -ignore-permissions: that flag leaves modes alone, not
	// access lists.
	if runtime.GOOS == "darwin" && e.ACL != nil && !macApplied && !pol.keepACL {
		if err := clearACL(f); err != nil {
			// With lists withheld (-ignore-acls among the reasons) a library
			// that will not load must not stop the restore: that flag is the
			// way out. Counted, not hidden.
			if !pol.macACLs && errors.Is(err, errACLUnavailable) {
				res.SkippedAttrs++
				res.leftOff(LeftAccessLists, e.Path)
			} else {
				return 0, false, fmt.Errorf("remove an inherited access list: %w", err)
			}
		}
	}
	if pol.perms && e.Mode != nil {
		// An item given the backup's own permissions gets exactly those: any
		// access list it inherited from the folder it was made in is removed,
		// or setting the group bits below would open its entries.
		if !aclApplied {
			if err := removeXattr(f, "system.posix_acl_access"); err != nil {
				return 0, false, fmt.Errorf("remove an inherited access list: %w", err)
			}
		}
		if e.Kind == kindDir && !defaultApplied {
			if err := removeXattr(f, "system.posix_acl_default"); err != nil {
				return 0, false, fmt.Errorf("remove an inherited default access list: %w", err)
			}
		}
		m := fileMode(e, pol, aclApplied)
		if err := f.Chmod(m); err != nil {
			return 0, false, fmt.Errorf("set the permissions: %w", err)
		}
		return m, true, nil
	}
	return 0, false, nil
}

// applyMacACL puts back a macOS access list, after the owner and before the
// permissions. It reports whether a list was set. A list that cannot be set
// stops the restore (the item would come back open to people the list kept
// out); one that names a user or group missing on this Mac is left off, counted
// and reported by path, because a restore onto a new Mac must not stop for it.
func applyMacACL(f *os.File, e metaEntry, pol metaPolicy, res *RestoreResult) (bool, error) {
	if e.ACL == nil {
		return false, nil // not read: nothing to put back
	}
	if pol.keepACL {
		// A file written in place keeps the list it has, not the saved one.
		if *e.ACL != "" {
			res.leftOff(LeftAccessLists, e.Path)
		}
		return false, nil
	}
	if runtime.GOOS != "darwin" || !pol.macACLs {
		if *e.ACL != "" {
			res.WithheldAttrs++
			res.leftOff(LeftAccessLists, e.Path)
		}
		return false, nil
	}
	if *e.ACL == "" {
		return false, nil // the item had none; the clear below removes an inherited one
	}
	if err := setACL(f, *e.ACL); err != nil {
		if errors.Is(err, errACLText) {
			res.ACLsLeftOff = append(res.ACLsLeftOff, e.Path)
			res.leftOff(LeftAccessLists, e.Path)
			return false, nil
		}
		return false, fmt.Errorf("could not set its access list (%v); pass -ignore-acls to restore without access lists", err)
	}
	return true, nil
}

func applyCapability(f *os.File, e metaEntry, pol metaPolicy, res *RestoreResult) {
	val, ok := e.Xattrs["security.capability"]
	if !ok || attrClass("security.capability") != attrSystem {
		return
	}
	if !pol.system {
		res.WithheldAttrs++
		res.leftOff(LeftAttributes, e.Path)
	} else if setXattr(f, "security.capability", val) != nil {
		res.SkippedAttrs++
		res.leftOff(LeftAttributes, e.Path)
	}
}

func wrap(name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}

// writeRestoredFile assembles one file from its chunks into a hidden temporary
// file beside it and puts it in place only once every chunk has arrived and
// the data is on disk, so a restore that stops part-way leaves no half-written
// file, and with overwrite the old file stays whole until the new one is
// complete. When the backup kept the file's permissions, the temporary file is
// created private and given its owner, attributes and permissions before any
// data is written, so the contents are never more open than the original's.
//
// With overwrite, a file whose permissions the backup did not keep (a backup
// made before v0.2.0, from Windows, or with -ignore-permissions) is written into
// the existing file, as restores always did, so it keeps the permissions and
// access list it has; a restore that stops part-way can leave it partly
// written.
//
// Without overwrite the file is published with a hard link, which fails if
// anything appeared at its name since the check before the restore.
func writeRestoredFile(root *os.Root, rel string, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error), me *metaEntry, pol metaPolicy, overwrite bool, res *RestoreResult) (int64, error) {
	before, _ := root.Lstat(filepath.FromSlash(rel))
	return writeRestoredFileFrom(root, rel, before, entries, fetch, me, pol, overwrite, res)
}

// writeRestoredFileFrom is writeRestoredFile with what the name held when the
// restore started (nil if nothing), recorded before any download.
func writeRestoredFileFrom(root *os.Root, rel string, before os.FileInfo, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error), me *metaEntry, pol metaPolicy, overwrite bool, res *RestoreResult) (int64, error) {
	return writeRestoredFileStream(root, rel, before, entries, func(w io.Writer) (int64, error) {
		return writeChunks(w, entries, fetch)
	}, me, pol, overwrite, res)
}

func writeRestoredFileStream(root *os.Root, rel string, before os.FileInfo, entries []chunkfmt.DynamicEntry, writeBody func(io.Writer) (int64, error), me *metaEntry, pol metaPolicy, overwrite bool, res *RestoreResult) (int64, error) {
	name := filepath.FromSlash(rel)
	// A Windows file is built and renamed in only when a saved owner and
	// access list will go on it; otherwise a file already there is written
	// in place and keeps the owner and access list it has.
	res.countWinWithheld(me, pol)
	kept := (me != nil && me.Mode != nil && pol.perms) || winReplaces(me, pol)
	perm := os.FileMode(0o666) // as os.Create: umask and default ACLs apply
	if kept {
		perm = 0o600
	}
	splitWin := false
	if overwrite && !kept && before != nil && before.Mode().IsRegular() {
		unsafe, err := res.inPlaceUnsafe(root, rel, name, entries)
		if err != nil {
			return 0, err
		}
		if !unsafe {
			return writeInPlaceStream(root, name, before, writeBody, me, pol, res)
		}
		// Put in place as a new file that is no more open than the one it
		// replaces (the umask can only close it further; on Windows it is
		// made private and given the replaced file's own access list).
		perm = before.Mode().Perm()
		splitWin = runtime.GOOS == "windows"
	}
	var (
		tmp string
		f   *os.File
		err error
	)
	if winReplaces(me, pol) || splitWin {
		// A saved owner and access list will go on this file, or the replaced
		// file's own list will: it is created owner-only, so nothing is
		// readable meanwhile.
		tmp, f, err = createRestoreTempPrivate(root, path.Dir(rel))
	} else {
		tmp, f, err = createRestoreTemp(root, path.Dir(rel), perm)
	}
	if err != nil {
		return 0, err
	}
	done := false
	defer func() {
		if !done {
			f.Close()
			root.Remove(tmp)
		}
	}()
	if splitWin {
		if err := copyAccessListFrom(root, name, before, f); err != nil {
			return 0, fmt.Errorf("it has other names (hard links) and is restored as a separate file, but the access list of the file it replaces could not be carried over (%v); restore into an empty folder", err)
		}
	}
	var mode os.FileMode
	modeSet := false
	// On a drive whose file IDs change on rename the file is read back after
	// it is published (checkPublished). A saved mode with no owner read would
	// stop that, so the file keeps owner read until it has been checked, and
	// then gets the saved mode.
	byContents := !res.idsSurviveRename(root, path.Dir(rel))
	closeAfterCheck := false
	if me != nil {
		apply := *me
		if byContents && apply.Mode != nil && pol.perms && *apply.Mode&0o400 == 0 {
			m := *apply.Mode | 0o400
			apply.Mode = &m
			closeAfterCheck = true
		}
		if mode, modeSet, err = applyMeta(f, apply, pol, res); err != nil {
			return 0, err
		}
	}
	// A Windows file's owner, access list, attributes and creation time are
	// set through a second handle on this same file, never by name. Its access
	// is private (it was created so) until the kept list goes on, after the
	// file is in place.
	wf, err := openWinFile(f, me, pol)
	if err != nil {
		return 0, err
	}
	defer wf.close()
	var out io.Writer = f
	var sum *contentSum
	if byContents {
		sum = newContentSum(f) // a drive whose file IDs change on rename (FAT, exFAT)
		out = sum
	}
	written, err := writeBody(out)
	if err != nil {
		return 0, err
	}
	if me != nil {
		// A write by a process without CAP_FSETID clears setuid and setgid:
		// they are set again now the data is in.
		if modeSet && mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
			if err := f.Chmod(mode); err != nil {
				return 0, fmt.Errorf("set the permissions: %w", err)
			}
			// Without CAP_FSETID, chmod can quietly drop setgid when the
			// file's group is not one of this process's groups: check.
			fi, err := f.Stat()
			if err != nil {
				return 0, err
			}
			if lost := mode & (os.ModeSetuid | os.ModeSetgid) &^ fi.Mode(); lost != 0 {
				return 0, fmt.Errorf("the system refused its setuid or setgid bit (this process lacks the right to set it); restore as root, or pass -ignore-ownership to leave it off")
			}
		}
		applyCapability(f, *me, pol, res)
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	wfi, err := f.Stat() // the file as written: what the name must be afterwards
	if err != nil {
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	// The time goes on before the file is published, so a failure here leaves
	// whatever was at the name untouched.
	if me != nil && me.MTime != 0 {
		t := time.Unix(0, me.MTime)
		if err := root.Chtimes(tmp, t, t); err != nil {
			return 0, fmt.Errorf("set its time: %w", err)
		}
	}
	if err := wf.setCreation(); err != nil {
		return 0, fmt.Errorf("set its creation time: %w", err)
	}
	// Only what was there before is replaced: a file that appears at the
	// name while this one downloads is left as it is, even with -overwrite.
	if err := publish(root, tmp, name, before, overwrite, res); err != nil {
		return 0, err
	}
	done = true
	afterPublish()
	if err := checkPublished(root, name, wfi, sum, closeAfterCheck); err != nil {
		return written, err
	}
	// Last of all: the kept owner and access list, then the attributes, with
	// read-only after everything else.
	if err := wf.finish(me, pol, res); err != nil {
		return written, fmt.Errorf("the file is in place, but %w", err)
	}
	return written, nil
}
