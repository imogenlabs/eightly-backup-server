package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A backup keeps, beside each file's contents, what a restore needs to rebuild
// the tree as it was: every folder (empty ones too), every symbolic link and
// its target, and each item's permissions, owner, modification time and
// extended attributes (POSIX ACLs among them). It is stored as JSON lines,
// zstd-compressed, in one or more ebs-meta-NNNN.blob files in the backup. The
// server stores and lists them like any other file, and agents up to v0.1.17,
// which restore only .didx files, ignore them.

const (
	metaVersion = 1
	metaPrefix  = "ebs-meta-"
	metaSuffix  = ".blob"

	// Per-record limits on what a restore will read from a server it may not
	// trust. Total entry count, total part count, and total stream bytes are
	// unbounded because metadata is streamed.
	maxMetaLine      = 8 << 20 // one entry, extended attributes included
	maxLinkTarget    = 4096
	maxXattrsPerItem = 1 << 20
	maxMacACL        = 64 << 10 // one macOS access list, as text
)

// metaPartSize is the compressed byte target per ebs-meta-NNNN.blob part,
// well under the server's 128 MiB per-blob limit. Package var so tests can
// lower it to exercise multi-part streaming.
var metaPartSize = 64 << 20

// Limits on the buffering decodeMeta wrapper used by unsealed restores (which
// materialize entries into a map). Streaming decodeMetaStream imposes only
// per-record bounds. Package vars so tests can lower them without huge inputs.
var (
	maxBufferedMetaBytes   int64 = 2 << 30
	maxBufferedMetaEntries       = 20_000_000
)

// metaHeader is the first line of the metadata. OS is where the backup was
// made: extended attribute names only mean something on the same system.
type metaHeader struct {
	V  int    `json:"v"`
	OS string `json:"os"`
	// NoAttrs lists the parts of the backup (Docker volumes read through
	// Docker) whose extended attributes and access lists were not kept, so a
	// restore can say so.
	NoAttrs []string `json:"na,omitempty"`
	// Machine is the identity of the Windows computer the backup was made on
	// (its computer SID). An owner and access list only mean something on
	// that same machine.
	Machine string `json:"mid,omitempty"`
	// SkippedLinks counts links left out on read because their names cannot
	// exist on this system (Windows skips links anyway).
	SkippedLinks     int      `json:"-"`
	SkippedLinkPaths []string `json:"-"`
}

// metaEntry is one item. Path is the item's path inside the backup, exactly as
// a restore computes it for a file (forward slashes, no leading slash).
//
// A Unix name or link target may hold bytes that are not UTF-8, which a JSON
// string cannot carry unchanged. Such a value is stored byte for byte, base64,
// in PathB or TargetB instead (see toWire and fromWire).
type metaEntry struct {
	Path    string            `json:"p,omitempty"`
	PathB   []byte            `json:"pb,omitempty"`
	Kind    string            `json:"k"` // kindFile, kindDir or kindLink
	Mode    *uint32           `json:"m,omitempty"`
	UID     *int              `json:"u,omitempty"`
	GID     *int              `json:"g,omitempty"`
	MTime   int64             `json:"t,omitempty"` // Unix nanoseconds
	Target  string            `json:"l,omitempty"` // a link's target, as text
	TargetB []byte            `json:"lb,omitempty"`
	Xattrs  map[string][]byte `json:"x,omitempty"`
	// Windows files and folders: the security descriptor in self-relative form
	// (owner, group and access list; never the audit list), the attribute
	// bits and the creation time (Unix nanoseconds). Older agents and other
	// systems ignore them.
	SD []byte  `json:"sd,omitempty"`
	FA *uint32 `json:"fa,omitempty"`
	CT int64   `json:"ct,omitempty"`
	// Hard is the path of the first name of the same file in this backup, on a
	// file that had several names. Every name keeps its own index, so an agent
	// that does not know this field restores each name as a separate file.
	Hard  string `json:"h,omitempty"`
	HardB []byte `json:"hb,omitempty"`
	// ACL is a macOS access list as the system writes it as text. Absent: it
	// was not read, so a restore never clears anything on that evidence. An
	// empty string: it was read and the item had none. Not kept in Xattrs: an
	// older agent would apply every attribute name on a Mac, but ignores a
	// field it does not know.
	ACL *string `json:"ma,omitempty"`
}

func (e metaEntry) toWire() metaEntry {
	if !utf8.ValidString(e.Path) {
		e.PathB, e.Path = []byte(e.Path), ""
	}
	if e.Target != "" && !utf8.ValidString(e.Target) {
		e.TargetB, e.Target = []byte(e.Target), ""
	}
	if e.Hard != "" && !utf8.ValidString(e.Hard) {
		e.HardB, e.Hard = []byte(e.Hard), ""
	}
	return e
}

func (e metaEntry) fromWire() metaEntry {
	if e.PathB != nil {
		e.Path, e.PathB = string(e.PathB), nil
	}
	if e.TargetB != nil {
		e.Target, e.TargetB = string(e.TargetB), nil
	}
	if e.HardB != nil {
		e.Hard, e.HardB = string(e.HardB), nil
	}
	return e
}

const (
	kindFile = "f"
	kindDir  = "d"
	kindLink = "l"
)

// unixMode turns Go's file mode into the permission bits a Unix system uses,
// setuid, setgid and sticky included.
func unixMode(m os.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		v |= 0o1000
	}
	return v
}

// goMode is the reverse of unixMode.
func goMode(v uint32) os.FileMode {
	m := os.FileMode(v & 0o777)
	if v&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if v&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if v&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

// metaRecorder collects entries during a backup.
type metaRecorder struct {
	entries []metaEntry
	seen    map[string]string // path -> kind
	links   int
	dirs    int
	// roots counts the folders given as sources: a backup that found nothing
	// but those has nothing to keep.
	roots int
	// droppedAttrs counts extended attributes left out: too large to keep, or
	// named with bytes that are not UTF-8.
	droppedAttrs int
	// unreadAttrs counts extended attributes this user or file system would
	// not let the backup read.
	unreadAttrs int
	// Windows items kept with their attributes, and with an owner and access
	// list; and files whose attributes or access list could not be read.
	winFiles, winPerms, unreadWin int
	// noAttrs lists the parts read without their attributes.
	noAttrs []string
	// hard tracks files with several names (see hardlink.go).
	hard hardLinks
	// conflict is the first path two sources gave two different things, which
	// no restore could put back; the backup stops on it before anything is
	// stored.
	conflict error
	// maxEntries, when positive, caps len(entries) so streamed sources stop as
	// soon as the entry cap is passed.
	maxEntries int
	limitErr   error
	// onEntry, when non-nil, streams cleaned entries straight to a caller sink
	// instead of buffering entries and seen in RAM.
	onEntry func(metaEntry) error
}

// sanitizeMeta drops invalid or oversized Windows fields, macOS ACLs, and
// extended attributes from e, incrementing rec.droppedAttrs for each dropped
// attribute when rec is non-nil.
func sanitizeMeta(e metaEntry, rec *metaRecorder) metaEntry {
	e.filterWinFields()
	if e.ACL != nil && (len(*e.ACL) > maxMacACL || strings.ContainsRune(*e.ACL, 0) || !utf8.ValidString(*e.ACL)) {
		e.ACL = nil
		if rec != nil {
			rec.droppedAttrs++
		}
	}
	for k := range e.Xattrs {
		if !utf8.ValidString(k) {
			delete(e.Xattrs, k)
			if rec != nil {
				rec.droppedAttrs++
			}
		}
	}
	if len(e.Xattrs) > 0 {
		names := make([]string, 0, len(e.Xattrs))
		for k := range e.Xattrs {
			names = append(names, k)
		}
		sort.Strings(names)
		size := 0
		for _, k := range names {
			size += len(k) + len(e.Xattrs[k])
			if size > maxXattrsPerItem {
				delete(e.Xattrs, k)
				if rec != nil {
					rec.droppedAttrs++
				}
			}
		}
	}
	return e
}

// Two sources that put anything else at one path (a folder and a file, two
// links) are a conflict. Attributes over the per-item limit a restore accepts
// are left out and counted, so a backup never holds something no restore
// would accept.
func (r *metaRecorder) add(e metaEntry) {
	if r == nil {
		return
	}
	if r.onEntry == nil {
		if r.seen == nil {
			r.seen = map[string]string{}
		}
		if k, ok := r.seen[e.Path]; ok {
			if (k != kindDir || e.Kind != kindDir) && r.conflict == nil {
				r.conflict = fmt.Errorf("two sources both hold %s (as a %s and a %s); back them up in separate runs, each with its own -id", e.Path, kindName(k), kindName(e.Kind))
			}
			return
		}
		if r.maxEntries > 0 && len(r.entries) >= r.maxEntries {
			if r.limitErr == nil {
				r.limitErr = usageErr("source has more than %d entries; split this into several backups with their own -id", r.maxEntries)
			}
			return
		}
		r.seen[e.Path] = e.Kind
	}
	e = sanitizeMeta(e, r)
	switch e.Kind {
	case kindLink:
		r.links++
	case kindDir:
		r.dirs++
	}
	if r.onEntry != nil {
		if err := r.onEntry(e); err != nil && r.conflict == nil {
			r.conflict = err
		}
		return
	}
	r.entries = append(r.entries, e)
}

// infoEntry fills an entry from what Lstat or Fstat returned.
func infoEntry(p, kind string, fi os.FileInfo) metaEntry {
	e := metaEntry{Path: p, Kind: kind, MTime: fi.ModTime().UnixNano()}
	if runtime.GOOS == "windows" {
		return e // only times mean the same thing on a Windows restore
	}
	m := unixMode(fi.Mode())
	e.Mode = &m
	if uid, gid, ok := fileOwner(fi); ok {
		e.UID, e.GID = &uid, &gid
	}
	return e
}

func metaPartName(i int) string { return fmt.Sprintf("%s%04d%s", metaPrefix, i+1, metaSuffix) }

// metaPartIndex reports which part a manifest file is, counting from 0.
// Canonical names are ebs-meta-0001.blob..ebs-meta-9999.blob and
// ebs-meta-10000.blob+ (no leading zero past 4 digits), with no upper cap.
func metaPartIndex(name string) (int, bool) {
	if !strings.HasPrefix(name, metaPrefix) || !strings.HasSuffix(name, metaSuffix) {
		return 0, false
	}
	mid := name[len(metaPrefix) : len(name)-len(metaSuffix)]
	if len(mid) < 4 {
		return 0, false
	}
	if len(mid) > 4 && mid[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(mid); i++ {
		if mid[i] < '0' || mid[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(mid)
	if err != nil || n < 1 {
		return 0, false
	}
	return n - 1, true
}

// errMetaTooLarge means the list of folders, links and permissions is over
// what a restore will read, so the backup stops rather than store it.
var errMetaTooLarge = errors.New("the list of folders, links and permissions is too large to store; back up fewer items per run")

// encodeMeta writes the entries as compressed JSON lines, split into parts. It
// enforces the limits decodeMeta applies, so a backup never stores metadata a
// restore would refuse.
func encodeMeta(goos string, entries []metaEntry) ([][]byte, error) {
	return encodeMetaWith(metaHeader{V: metaVersion, OS: goos}, entries)
}

func encodeMetaWith(h metaHeader, entries []metaEntry) ([][]byte, error) {
	var parts [][]byte
	w, err := newMetaStreamWriter(h, func(_ int, partData []byte) error {
		parts = append(parts, append([]byte(nil), partData...))
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := w.WriteEntry(e); err != nil {
			w.Abort()
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return parts, nil
}

// decodeMeta reads compressed JSON lines into a map, enforcing both per-record
// bounds and total decompressed byte / entry limits against hostile streams.
func decodeMeta(r io.Reader) (metaHeader, map[string]metaEntry, error) {
	out := map[string]metaEntry{}
	h, err := decodeMetaStreamWithLimit(r, runtime.GOOS, maxBufferedMetaBytes, func(e metaEntry) error {
		if len(out) >= maxBufferedMetaEntries {
			return errors.New("too many entries")
		}
		if _, dup := out[e.Path]; dup {
			return fmt.Errorf("%q is listed twice", e.Path)
		}
		out[e.Path] = e
		return nil
	})
	if err != nil {
		return h, nil, err
	}
	return h, out, nil
}

// capReader reads at most left bytes and then fails, so data over the limit is
// an error rather than a stream that seems to end early.
type capReader struct {
	r        io.Reader
	left     int64
	hitLimit bool
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			c.hitLimit = true
			return 0, errMetaTooLarge
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// canSkipWindowsLink reports whether a symlink entry that failed Windows path
// or link-target checks may be safely skipped on Windows rather than failing
// the restore. It still refuses unsafe/traversal paths, NUL bytes, oversized
// link targets, and malformed metadata fields.
func canSkipWindowsLink(e metaEntry) bool {
	if e.Kind != kindLink || !validRestorePathForOS(e.Path, "linux") {
		return false
	}
	if e.Target != "" && (len(e.Target) > maxLinkTarget || strings.ContainsRune(e.Target, 0)) {
		return false
	}
	if e.Hard != "" {
		return false
	}
	if e.Mode != nil && *e.Mode&^0o7777 != 0 {
		return false
	}
	if (e.UID != nil && *e.UID < 0) || (e.GID != nil && *e.GID < 0) {
		return false
	}
	if len(e.SD) > 0 {
		if err := checkSD(e.SD); err != nil {
			return false
		}
	}
	if e.ACL != nil && (len(*e.ACL) > maxMacACL || strings.ContainsRune(*e.ACL, 0)) {
		return false
	}
	size := 0
	for k, v := range e.Xattrs {
		size += len(k) + len(v)
		if k == "" || strings.ContainsRune(k, 0) {
			return false
		}
	}
	return size <= maxXattrsPerItem
}

func checkMetaEntry(e metaEntry) error {
	return checkMetaEntryForOS(e, runtime.GOOS)
}

func checkMetaEntryForOS(e metaEntry, goos string) error {
	if !validRestorePathForOS(e.Path, goos) {
		return fmt.Errorf("unsafe path %q", e.Path)
	}
	switch e.Kind {
	case kindFile, kindDir:
		if e.Target != "" {
			return fmt.Errorf("%q: only a link has a target", e.Path)
		}
	case kindLink:
		if e.Target == "" || len(e.Target) > maxLinkTarget || strings.ContainsRune(e.Target, 0) {
			return fmt.Errorf("%q: bad link target", e.Path)
		}
	default:
		return fmt.Errorf("%q: unknown kind %q", e.Path, e.Kind)
	}
	if e.Hard != "" {
		if e.Kind != kindFile {
			return fmt.Errorf("%q: only a file can be a hard link", e.Path)
		}
		if !validRestorePathForOS(e.Hard, goos) || e.Hard == e.Path {
			return fmt.Errorf("%q: bad hard link to %q", e.Path, e.Hard)
		}
	}
	if e.Mode != nil && *e.Mode&^0o7777 != 0 {
		return fmt.Errorf("%q: bad mode %o", e.Path, *e.Mode)
	}
	if (e.UID != nil && *e.UID < 0) || (e.GID != nil && *e.GID < 0) {
		return fmt.Errorf("%q: bad owner", e.Path)
	}
	if len(e.SD) > 0 {
		if err := checkSD(e.SD); err != nil {
			return fmt.Errorf("%q: %w", e.Path, err)
		}
	}
	if e.ACL != nil && (len(*e.ACL) > maxMacACL || strings.ContainsRune(*e.ACL, 0)) {
		return fmt.Errorf("%q: bad access list", e.Path)
	}
	size := 0
	for k, v := range e.Xattrs {
		size += len(k) + len(v)
		if k == "" || strings.ContainsRune(k, 0) {
			return fmt.Errorf("%q: bad attribute name", e.Path)
		}
	}
	if size > maxXattrsPerItem {
		return fmt.Errorf("%q: attributes too large", e.Path)
	}
	return nil
}

// validRestorePath accepts a clean relative path with forward slashes that
// stays inside the restore folder. On Windows, where a backslash separates
// folders and a colon names a drive or stream, neither may appear in a name.
func validRestorePath(p string) bool {
	return validRestorePathForOS(p, runtime.GOOS)
}

func validRestorePathForOS(p, goos string) bool {
	if p == "" || p == "." || strings.ContainsRune(p, 0) {
		return false
	}
	if path.IsAbs(p) || path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") {
		return false
	}
	return goos != "windows" || !strings.ContainsAny(p, `\:`)
}

// sortedByDepth returns the paths parents first.
func sortedByDepth(paths []string) []string {
	out := append([]string(nil), paths...)
	sort.Slice(out, func(i, j int) bool {
		di, dj := strings.Count(out[i], "/"), strings.Count(out[j], "/")
		if di != dj {
			return di < dj
		}
		return out[i] < out[j]
	})
	return out
}
