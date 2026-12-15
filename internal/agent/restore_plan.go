package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// validManifestFilename mirrors the server-side validFilename guard
// (pkg/api/backup/handlers.go): a manifest filename must be a single path
// component with no traversal segments and no absolute/volume prefix. A
// malicious server could otherwise hand us a filename like "..__..__etc__passwd"
// (which "__"→"/" turns into "../../etc/passwd") or an absolute path; either
// would let a restore escape dest and clobber arbitrary files — an
// RCE-adjacent write primitive (EBS-106).
func validManifestFilename(name string) bool {
	if name == "" {
		return false
	}
	// Reject absolute paths and Windows volume/UNC prefixes outright.
	if filepath.IsAbs(name) {
		return false
	}
	if filepath.VolumeName(name) != "" {
		return false
	}
	// A manifest filename is a single component — no directory separators of
	// either flavour, and no parent-directory traversal segments.
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	if filepath.Base(name) != name {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	return true
}

// restoreFile is one file in the backup: its index's name and checksum in the
// manifest, and its path.
type restoreFile struct{ name, csum, rel string }

type prepareOptions struct {
	Datastore  string
	BackupType string
	BackupID   string
	BackupTime string
	MasterKey  []byte
	RequireKey bool
	KeepLinks  bool
}

type preparedRestore struct {
	timestamp    string
	backupType   string
	manifest     *chunkfmt.Manifest
	verified     bool
	files        []restoreFile
	hdr          metaHeader
	meta         map[string]metaEntry
	plan         *restorePlan
	metaProblems []string
	// Optional sealed-backup hooks (nil for unsealed restores).
	sealed    *openedSealedBackup
	sealedSrc *sealedRestoreSource
	fetch     func(digest string) ([]byte, error)
	getIndex  func(f restoreFile) ([]chunkfmt.DynamicEntry, error)
}

// prepareRestore loads and authenticates a backup's manifest and metadata list
// and turns them into a validated restore plan. Both the real restore and the
// server-side dry run call this function so they check the exact same rules.
func prepareRestore(src RestoreSource, opts prepareOptions) (*preparedRestore, error) {
	if src == nil {
		return nil, errors.New("refusing to restore: restore source is nil")
	}
	typ := opts.BackupType
	if typ == "" {
		typ = "host"
	}
	ts := opts.BackupTime
	if ts == "" {
		snaps, err := src.ListSnapshots(opts.Datastore, typ, opts.BackupID)
		if err != nil {
			return nil, fmt.Errorf("list snapshots: %w", err)
		}
		if len(snaps) == 0 {
			return nil, fmt.Errorf("no snapshots for %s/%s", typ, opts.BackupID)
		}
		ts = snaps[len(snaps)-1] // latest
	}

	manifest, err := src.GetManifest(opts.Datastore, typ, opts.BackupID, ts)
	if err != nil {
		return nil, fmt.Errorf("get manifest: %w", err)
	}
	return prepareRestoreWithManifest(src, manifest, typ, ts, opts)
}

func prepareRestoreWithManifest(src RestoreSource, manifest *chunkfmt.Manifest, typ, ts string, opts prepareOptions) (*preparedRestore, error) {

	// EBS-106: the manifest is server-supplied and drives every restore path, so
	// it is untrusted input. Verify its HMAC-SHA256 signature with the datastore
	// master key before acting on any filename.
	verified := false
	if opts.RequireKey && len(opts.MasterKey) == 0 {
		return nil, fmt.Errorf("refusing to restore: master key is required")
	}
	if len(opts.MasterKey) > 0 {
		if len(opts.MasterKey) != 32 {
			return nil, fmt.Errorf("invalid master key: expected 32 bytes, got %d", len(opts.MasterKey))
		}
		var mk chunkfmt.MasterKey
		copy(mk[:], opts.MasterKey)
		// A keyed datastore always signs its manifests, so an unsigned manifest on
		// a keyed restore is itself suspect (a stripped signature). Require one
		// (EBS-126 strict semantics for the keyed agent path).
		if verr := chunkfmt.EnforceManifestSignature(manifest, mk.HMACKey(), true); verr != nil {
			return nil, fmt.Errorf("refusing to restore: manifest signature invalid: %w", verr)
		}
		verified = true
	}

	if manifest.PathFormat != 0 && manifest.PathFormat != chunkfmt.PathFormatEscaped {
		return nil, fmt.Errorf("this backup uses path format %d, which this agent is too old to restore", manifest.PathFormat)
	}

	// Downgrade guard: any manifest that carries sealed layout names under a
	// non-sealed path_format is refused before touching disk.
	for _, mf := range manifest.Files {
		if chunkfmt.IsSealedLayoutName(mf.Filename) {
			return nil, fmt.Errorf("refusing to restore: manifest contains sealed backup file %q under path format %d", mf.Filename, manifest.PathFormat)
		}
	}

	var files []restoreFile
	parts := map[int]chunkfmt.ManifestFile{}
	for _, mf := range manifest.Files {
		if i, ok := metaPartIndex(mf.Filename); ok {
			parts[i] = mf
			continue
		}
		if !strings.HasSuffix(strings.ToLower(mf.Filename), ".didx") {
			continue
		}
		// The "__"→"/" rewrite turns "__" sequences into separators, so
		// traversal segments in the server-supplied filename could otherwise
		// escape dest (EBS-106).
		if !validManifestFilename(mf.Filename) {
			return nil, fmt.Errorf("refusing to restore: unsafe manifest filename %q", mf.Filename)
		}
		rel := legacyIndexName(mf.Filename)
		if manifest.PathFormat == chunkfmt.PathFormatEscaped {
			var derr error
			if rel, derr = decodeIndexName(mf.Filename); derr != nil {
				return nil, fmt.Errorf("refusing to restore: %w", derr)
			}
		}
		rel = filepath.ToSlash(rel)
		if !validRestorePath(rel) {
			return nil, fmt.Errorf("refusing to restore %q: the path leaves the restore folder", mf.Filename)
		}
		// A verified manifest's checksums are what make each file's chunk list
		// genuine: without them a server could swap a file's contents under the
		// signed permissions (a setuid program, say).
		if verified && mf.CSum == "" {
			return nil, fmt.Errorf("refusing to restore: %s has no checksum in the signed manifest", mf.Filename)
		}
		files = append(files, restoreFile{name: mf.Filename, csum: mf.CSum, rel: rel})
	}

	hdr, meta, err := loadMeta(src, opts.Datastore, typ, opts.BackupID, ts, parts)
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: the list of folders, links and permissions: %w", err)
	}

	plan, err := planRestore(files, meta, opts.KeepLinks)
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: %w", err)
	}

	return &preparedRestore{
		timestamp:    ts,
		backupType:   typ,
		manifest:     manifest,
		verified:     verified,
		files:        files,
		hdr:          hdr,
		meta:         meta,
		plan:         plan,
		metaProblems: matchMetaAndFiles(files, meta),
	}, nil
}

// matchMetaAndFiles checks that every file entry in the metadata list has a
// file index in the backup and every file in the backup has a file entry in
// the metadata list. A backup without metadata returns nil.
func matchMetaAndFiles(files []restoreFile, meta map[string]metaEntry) []string {
	if meta == nil {
		return nil
	}
	fileSet := make(map[string]bool, len(files))
	for _, f := range files {
		fileSet[f.rel] = true
	}
	var problems []string
	for _, e := range meta {
		if e.Kind == kindFile && !fileSet[e.Path] {
			problems = append(problems, fmt.Sprintf("%s is in the folder and permission list but has no file in the backup", e.Path))
		}
	}
	for _, f := range files {
		if e, ok := meta[f.rel]; !ok || e.Kind != kindFile {
			problems = append(problems, fmt.Sprintf("%s is in the backup but missing from the folder and permission list", f.rel))
		}
	}
	sort.Strings(problems)
	return problems
}

// loadMeta downloads the metadata parts, checks each against the manifest,
// and decodes them. A backup without them returns nil.
func loadMeta(src RestoreSource, ds, typ, id, ts string, parts map[int]chunkfmt.ManifestFile) (metaHeader, map[string]metaEntry, error) {
	if len(parts) == 0 {
		return metaHeader{}, nil, nil
	}
	var readers []io.Reader
	for i := 0; i < len(parts); i++ {
		mf, ok := parts[i]
		if !ok {
			return metaHeader{}, nil, fmt.Errorf("part %d of %d is missing", i+1, len(parts))
		}
		data, err := src.GetFile(ds, typ, id, ts, mf.Filename)
		if err != nil {
			return metaHeader{}, nil, fmt.Errorf("download %s: %w", mf.Filename, err)
		}
		sum := sha256.Sum256(data)
		if mf.CSum == "" || !strings.EqualFold(hex.EncodeToString(sum[:]), mf.CSum) {
			return metaHeader{}, nil, fmt.Errorf("%s does not match the backup's list of files", mf.Filename)
		}
		readers = append(readers, bytes.NewReader(data))
	}
	return decodeMeta(io.MultiReader(readers...))
}

var (
	errIndexMismatch = errors.New("its index does not match the backup's list of files")
	errChunkMismatch = errors.New("does not match its fingerprint")
)

func getValidatedIndex(src RestoreSource, ds, typ, id, ts string, f restoreFile) ([]chunkfmt.DynamicEntry, error) {
	didx, err := src.GetFile(ds, typ, id, ts, f.name)
	if err != nil {
		return nil, fmt.Errorf("download index %s: %w", f.name, err)
	}
	if f.csum != "" {
		if sum := sha256.Sum256(didx); !strings.EqualFold(hex.EncodeToString(sum[:]), f.csum) {
			return nil, fmt.Errorf("refusing to restore %s: %w", f.rel, errIndexMismatch)
		}
	}
	entries, err := chunkfmt.ParseDynamicIndex(didx) // EOS-2453: both layouts
	if err != nil {
		return nil, fmt.Errorf("parse index %s: %w", f.name, err)
	}
	return entries, nil
}

func fetchVerifiedChunk(src RestoreSource, ds, dig string) ([]byte, error) {
	data, err := src.GetChunk(ds, dig)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != dig {
		return nil, fmt.Errorf("chunk %.12s %w", dig, errChunkMismatch)
	}
	return data, nil
}

// restorePlan is every path a restore makes, and its kind.
type restorePlan struct {
	// before is what each name held when the restore started (precheck),
	// before anything was downloaded; a name absent then is not in it. Only
	// those items may be replaced, and only with -overwrite.
	before           map[string]os.FileInfo
	kinds            map[string]string
	dirs             []string // parents first
	links            []string
	skippedLinks     int
	skippedLinkPaths []string
	// leaderOf maps each name that is a hard link to the first name of its
	// file; groups is the reverse (see restore_hardlink.go).
	leaderOf map[string]string
	groups   map[string][]string
}

// planRestore lists every path the restore makes. keepLinks is false on
// Windows, where links are skipped: they are counted and left out of the plan,
// so a file already at a link's name does not stop the restore.
func planRestore(files []restoreFile, meta map[string]metaEntry, keepLinks bool) (*restorePlan, error) {
	p := &restorePlan{kinds: map[string]string{}}
	for _, f := range files {
		if _, dup := p.kinds[f.rel]; dup {
			return nil, fmt.Errorf("%q is in the backup twice", f.rel)
		}
		p.kinds[f.rel] = kindFile
	}
	for _, e := range meta {
		switch e.Kind {
		case kindDir, kindLink:
			if e.Kind == kindLink && !keepLinks {
				p.skippedLinks++
				p.skippedLinkPaths = append(p.skippedLinkPaths, e.Path)
				continue
			}
			if k, ok := p.kinds[e.Path]; ok {
				return nil, fmt.Errorf("%q is in the backup as both a %s and a %s", e.Path, kindName(k), kindName(e.Kind))
			}
			p.kinds[e.Path] = e.Kind
		}
	}
	// Every folder that holds something is made, and must not be a file or a
	// link in the backup: a link that holds another item would let a later
	// write go wherever the link points.
	for name := range p.kinds {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			switch k := p.kinds[dir]; k {
			case "":
				p.kinds[dir] = kindDir
			case kindDir:
			default:
				return nil, fmt.Errorf("%q is a %s in the backup but holds %q", dir, kindName(k), name)
			}
		}
	}
	var dirs []string
	for name, k := range p.kinds {
		switch k {
		case kindDir:
			dirs = append(dirs, name)
		case kindLink:
			p.links = append(p.links, name)
		}
	}
	p.dirs = sortedByDepth(dirs)
	sort.Strings(p.links)
	if err := p.planHardLinks(meta); err != nil {
		return nil, err
	}
	return p, nil
}

func kindName(k string) string {
	switch k {
	case kindDir:
		return "folder"
	case kindLink:
		return "symbolic link"
	}
	return "file"
}

type nameClash struct {
	dir    string
	first  string
	second string
}

// findCaseFoldClashes returns every pair of planned names in the same folder
// that fold to the same key on a case-insensitive file system.
func findCaseFoldClashes(p *restorePlan) []nameClash {
	names := make([]string, 0, len(p.kinds))
	for name := range p.kinds {
		names = append(names, name)
	}
	sort.Strings(names)
	first := map[string]string{}
	var clashes []nameClash
	for _, name := range names {
		dir := path.Dir(name)
		key := dir + "\x00" + foldName(path.Base(name))
		prev, dup := first[key]
		if !dup {
			first[key] = name
			continue
		}
		clashes = append(clashes, nameClash{dir: dir, first: prev, second: name})
	}
	return clashes
}

// foldName is a name as any case-insensitive file system compares it: upper
// case first (as NTFS and APFS compare, which joins I and dotless ı), then
// full Unicode case folding (as Linux casefold folders compare, which joins ß
// and ss, and Σ, σ and ς), on the normalized name. A pair this joins that a
// particular file system keeps apart is refused only where the folder ignores
// case, which is the safe side.
func foldName(s string) string {
	return norm.NFC.String(cases.Fold().String(strings.ToUpper(norm.NFC.String(s))))
}
