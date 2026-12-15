package agent

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type sealedStreamLayout struct {
	key        chunkfmt.SealKey
	keyUsed    string
	header     chunkfmt.SealHeader
	headerRaw  []byte
	partFiles  map[int]chunkfmt.ManifestFile
	didxFiles  map[int]chunkfmt.ManifestFile
	manifest   *chunkfmt.Manifest
	timestamp  string
	backupType string
}

// validateSealedStreamLayout validates a format-4 manifest layout, downloads
// and verifies seal.blob, and derives + verifies the sealing key.
func validateSealedStreamLayout(c *client, cfg Config, typ, id, ts string, manifest *chunkfmt.Manifest) (*sealedStreamLayout, error) {
	if manifest == nil {
		return nil, errors.New("refusing to restore: missing backup manifest")
	}
	parsedTS, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: invalid backup timestamp %q: %w", ts, err)
	}
	if manifest.BackupType != typ || manifest.BackupID != id || !manifest.BackupTime.Equal(parsedTS) {
		return nil, fmt.Errorf("refusing to restore: manifest identity (%s/%s @ %s) does not match requested backup (%s/%s @ %s)",
			manifest.BackupType, manifest.BackupID, manifest.BackupTime.UTC().Format(time.RFC3339), typ, id, parsedTS.UTC().Format(time.RFC3339))
	}
	if len(cfg.MasterKey) > 0 {
		if len(cfg.MasterKey) != 32 {
			return nil, fmt.Errorf("invalid master key: expected 32 bytes, got %d", len(cfg.MasterKey))
		}
		var mk chunkfmt.MasterKey
		copy(mk[:], cfg.MasterKey)
		if verr := chunkfmt.EnforceManifestSignature(manifest, mk.HMACKey(), true); verr != nil {
			return nil, fmt.Errorf("refusing to restore: manifest signature invalid: %w", verr)
		}
	}

	var (
		headerFile chunkfmt.ManifestFile
		hasHeader  bool
		partFiles  = map[int]chunkfmt.ManifestFile{}
		didxFiles  = map[int]chunkfmt.ManifestFile{}
		seenNames  = map[string]bool{}
		maxDidx    int
	)
	for _, mf := range manifest.Files {
		if seenNames[mf.Filename] {
			return nil, fmt.Errorf("refusing to restore: sealed manifest lists %q twice", mf.Filename)
		}
		seenNames[mf.Filename] = true
		switch {
		case mf.Filename == chunkfmt.SealHeaderFile:
			headerFile = mf
			hasHeader = true
		default:
			if n, ok := chunkfmt.SealArchivePartIndex(mf.Filename); ok {
				partFiles[n] = mf
				continue
			}
			if n, ok := chunkfmt.SealIndexPartIndex(mf.Filename); ok {
				didxFiles[n] = mf
				if n > maxDidx {
					maxDidx = n
				}
				continue
			}
			return nil, fmt.Errorf("refusing to restore: sealed manifest contains unexpected file %q", mf.Filename)
		}
	}
	if !hasHeader || len(partFiles) == 0 || len(didxFiles) == 0 {
		return nil, errors.New("refusing to restore: sealed manifest is missing required sealed backup files")
	}
	if len(didxFiles) != maxDidx {
		for i := 1; i <= maxDidx; i++ {
			if _, ok := didxFiles[i]; !ok {
				return nil, fmt.Errorf("refusing to restore: sealed manifest is missing %s", chunkfmt.SealIndexPartName(i))
			}
		}
	}

	headerBytes, err := c.GetFileCapped(cfg.Datastore, typ, id, ts, chunkfmt.SealHeaderFile, maxSealedHeaderDownload)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", chunkfmt.SealHeaderFile, err)
	}
	if err := checkManifestCSum(headerBytes, headerFile); err != nil {
		return nil, err
	}
	hdr, err := chunkfmt.ParseSealHeader(headerBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", chunkfmt.SealHeaderFile, err)
	}
	if len(partFiles) != hdr.ArchiveParts {
		return nil, fmt.Errorf("refusing to restore: sealed manifest has %d archive part(s), header declares %d", len(partFiles), hdr.ArchiveParts)
	}
	for i := 1; i <= hdr.ArchiveParts; i++ {
		if _, ok := partFiles[i]; !ok {
			return nil, fmt.Errorf("refusing to restore: sealed manifest is missing %s", chunkfmt.SealArchivePartName(i))
		}
	}

	k, keyUsed, err := sealKeyFor(cfg, hdr)
	if err != nil {
		return nil, err
	}
	checkPub, _ := k.CheckKeyPair()
	if subtle.ConstantTimeCompare(hdr.CheckPublicKey, checkPub) != 1 {
		return nil, errors.New(errWrongSealKeyText)
	}

	return &sealedStreamLayout{
		key:        k,
		keyUsed:    keyUsed,
		header:     hdr,
		headerRaw:  headerBytes,
		partFiles:  partFiles,
		didxFiles:  didxFiles,
		manifest:   manifest,
		timestamp:  ts,
		backupType: typ,
	}, nil
}

func (l *sealedStreamLayout) openStream(c *client, ds, typ, id, ts string) (io.ReadCloser, error) {
	rc, err := chunkfmt.OpenArchiveStream(l.key, l.headerRaw, func(i int) ([]byte, error) {
		mf := l.partFiles[i]
		data, ferr := c.GetFileCapped(ds, typ, id, ts, mf.Filename, maxSealedPartDownload)
		if ferr != nil {
			return nil, ferr
		}
		if cerr := checkManifestCSum(data, mf); cerr != nil {
			return nil, cerr
		}
		return data, nil
	})
	if err != nil {
		if strings.Contains(err.Error(), "wrong sealing key") || strings.Contains(err.Error(), "wrong key or tampered data") {
			return nil, fmt.Errorf("%s: %w", errWrongSealKeyText, err)
		}
		return nil, fmt.Errorf("open sealed archive: %w", err)
	}
	return rc, nil
}

func (l *sealedStreamLayout) orderedDidxFiles() []chunkfmt.ManifestFile {
	out := make([]chunkfmt.ManifestFile, len(l.didxFiles))
	for i := 1; i <= len(l.didxFiles); i++ {
		out[i-1] = l.didxFiles[i]
	}
	return out
}

// verifyArchivePiecesInDidxParts verifies in O(1) RAM that every unique piece
// digest in archivePieces is listed in one of the manifest's .didx files, while
// checking each .didx part's size and checksum against the manifest.
func verifyArchivePiecesInDidxParts(c *client, ds, typ, id, ts string, didxFiles []chunkfmt.ManifestFile, archivePieces *pieceDigestSorter, tempDir string) error {
	didxSorter, err := newPieceDigestSorter(tempDir)
	if err != nil {
		return err
	}
	defer didxSorter.Close()

	for _, mf := range didxFiles {
		if mf.CSum == "" {
			return fmt.Errorf("refusing to restore: %s is missing its checksum in the backup's list of files", mf.Filename)
		}
		if mf.Size < 0 {
			return fmt.Errorf("refusing to restore: %s declares negative size %d", mf.Filename, mf.Size)
		}
		capBytes := mf.Size
		if mf.Filename != chunkfmt.SealIndexFile {
			if mf.Size > maxSealedDidxPartDownload {
				return fmt.Errorf("%w: %s declares %d bytes, limit is %d", errResponseTooLarge, mf.Filename, mf.Size, maxSealedDidxPartDownload)
			}
		}
		rc, err := c.GetFileStream(ds, typ, id, ts, mf.Filename)
		if err != nil {
			return fmt.Errorf("download %s: %w", mf.Filename, err)
		}
		reader := newResettableLimitReader(rc, capBytes, mf.Filename)
		nBytes, sumHex, serr := streamDynamicIndexDigests(reader, func(dig [32]byte) error {
			return didxSorter.Add(dig, 0)
		})
		_ = rc.Close()
		if serr != nil {
			return fmt.Errorf("parse %s: %w", mf.Filename, serr)
		}
		if nBytes != mf.Size {
			return fmt.Errorf("refusing to restore: %s size (%d) does not match the backup's list of files (%d)", mf.Filename, nBytes, mf.Size)
		}
		if !strings.EqualFold(sumHex, mf.CSum) {
			return fmt.Errorf("refusing to restore: %s does not match the backup's list of files", mf.Filename)
		}
	}

	didxFile, err := os.CreateTemp(tempDir, "ebs-didx-sorted-*.bin")
	if err != nil {
		return err
	}
	didxName := didxFile.Name()
	defer func() {
		_ = didxFile.Close()
		_ = os.Remove(didxName)
	}()
	dbw := bufio.NewWriterSize(didxFile, 64<<10)
	if err := didxSorter.MergeUnique(func(dig [32]byte, _ uint64) error {
		_, werr := dbw.Write(dig[:])
		return werr
	}); err != nil {
		return err
	}
	if err := dbw.Flush(); err != nil {
		return err
	}
	if _, err := didxFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	dbr := bufio.NewReaderSize(didxFile, 64<<10)
	var curDidx [32]byte
	nextDidx := func() (bool, error) {
		_, rerr := io.ReadFull(dbr, curDidx[:])
		if rerr == io.EOF {
			return false, nil
		}
		if rerr != nil {
			return false, rerr
		}
		return true, nil
	}
	haveDidx, derr := nextDidx()
	if derr != nil {
		return derr
	}

	return archivePieces.MergeUnique(func(want [32]byte, _ uint64) error {
		for haveDidx && bytes.Compare(curDidx[:], want[:]) < 0 {
			var err error
			haveDidx, err = nextDidx()
			if err != nil {
				return err
			}
		}
		if !haveDidx || curDidx != want {
			idHex := hex.EncodeToString(want[:])
			return fmt.Errorf("refusing to restore: sealed archive references piece %s not listed in piece index", idHex[:12])
		}
		return nil
	})
}

// listSealedStream validates a format-4 sealed backup and streams its file
// entries in sorted path order via external sort.
func listSealedStream(c *client, cfg Config, typ, id, ts string, manifest *chunkfmt.Manifest, emit func(SealedFileEntry) error) error {
	layout, err := validateSealedStreamLayout(c, cfg, typ, id, ts, manifest)
	if err != nil {
		return err
	}
	tempDir, err := os.MkdirTemp("", "ebs-seal-list-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	pieceSorter, err := newPieceDigestSorter(tempDir)
	if err != nil {
		return err
	}
	defer pieceSorter.Close()

	treeSorter, err := newPathKindSorter(tempDir)
	if err != nil {
		return err
	}
	defer treeSorter.Close()

	listSorter, err := newPathKindSorter(tempDir)
	if err != nil {
		return err
	}
	defer listSorter.Close()

	hardEdges, err := newStrPairSorter(tempDir)
	if err != nil {
		return err
	}
	defer hardEdges.Close()
	var hardEdgeCount int64

	rc, err := layout.openStream(c, cfg.Datastore, typ, id, ts)
	if err != nil {
		return err
	}
	_, readErr := newSealedStreamReader(rc).ReadAll(typ, id, ts, sealedStreamCallbacks{
		OnPiece: func(_ int64, dig [32]byte, _ int64, _ int64) error {
			return pieceSorter.Add(dig, 0)
		},
		OnFile: func(_ int64, p string, size int64, _ [32]byte, _ int64) error {
			if err := treeSorter.Add(p, pathKindFile); err != nil {
				return err
			}
			return listSorter.AddVal(p, pathKindFile, uint64(size))
		},
		OnMeta: func(e metaEntry) error {
			switch e.Kind {
			case kindDir:
				return treeSorter.Add(e.Path, pathKindDir)
			case kindLink:
				if runtime.GOOS == "windows" {
					return treeSorter.Add(e.Path, pathKindSkippedLink)
				}
				return treeSorter.Add(e.Path, pathKindLink)
			default:
				if err := treeSorter.Add(e.Path, pathKindMetaFile); err != nil {
					return err
				}
				if e.Hard != "" {
					if err := treeSorter.Add(e.Path, pathKindHardFollower); err != nil {
						return err
					}
					if err := treeSorter.Add(e.Hard, pathKindHardTarget); err != nil {
						return err
					}
					if err := hardEdges.Add(e.Path, e.Hard, 0); err != nil {
						return err
					}
					hardEdgeCount++
				}
				return nil
			}
		},
		OnSkippedLink: func(p string) error {
			return treeSorter.Add(p, pathKindSkippedLink)
		},
	})
	closeErr := rc.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := verifyArchivePiecesInDidxParts(c, cfg.Datastore, typ, id, ts, layout.orderedDidxFiles(), pieceSorter, tempDir); err != nil {
		return err
	}
	tv, err := validateSortedTreeDetailed(treeSorter, nil)
	if err != nil {
		return fmt.Errorf("refusing to list: %w", err)
	}
	if resolvedPath, err := resolveHardLinksExternal(tempDir, hardEdges, hardEdgeCount, tv.hasMultiHopHardLinks); err != nil {
		return fmt.Errorf("refusing to list: %w", err)
	} else if resolvedPath != "" {
		_ = os.Remove(resolvedPath)
	}
	if emit == nil {
		return nil
	}
	return listSorter.Merge(func(p string, _ byte, sz uint64) error {
		return emit(SealedFileEntry{Path: p, Size: int64(sz)})
	})
}

type matchedStreamFile struct {
	Path     string
	Size     int64
	SHA256   string
	StartOff int64
}

func restoreSealedStream(c *client, cfg Config, typ, id, ts string, manifest *chunkfmt.Manifest, opts RestoreOptions, log func(string)) (*RestoreResult, error) {
	layout, err := validateSealedStreamLayout(c, cfg, typ, id, ts, manifest)
	if err != nil {
		return nil, err
	}
	if len(opts.Paths) > 0 {
		return restoreSealedStreamFiltered(c, cfg, typ, id, ts, layout, opts, log)
	}
	return restoreSealedStreamFull(c, cfg, typ, id, ts, layout, opts.Dest, log)
}

func restoreSealedStreamFiltered(c *client, cfg Config, typ, id, ts string, layout *sealedStreamLayout, opts RestoreOptions, log func(string)) (*RestoreResult, error) {
	filters := make([]string, 0, len(opts.Paths))
	for _, raw := range opts.Paths {
		p := strings.Trim(filepath.ToSlash(raw), "/")
		if p == "" || !validRestorePath(p) {
			return nil, fmt.Errorf("invalid -path %q", raw)
		}
		filters = append(filters, p)
	}
	matchesFilter := func(target, f string) bool {
		return target == f || strings.HasPrefix(target, f+"/")
	}
	filterHit := make([]bool, len(filters))
	matchesAny := func(target string) bool {
		hit := false
		for i, f := range filters {
			if matchesFilter(target, f) {
				filterHit[i] = true
				hit = true
			}
		}
		return hit
	}
	wantedAncestors := map[string]bool{}
	for _, f := range filters {
		for dir := path.Dir(f); dir != "."; dir = path.Dir(dir) {
			wantedAncestors[dir] = true
		}
	}

	tempDir, err := os.MkdirTemp("", "ebs-seal-path-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tempDir)

	pieceDisk, err := newSealedPieceIndexDisk(tempDir)
	if err != nil {
		return nil, err
	}
	defer pieceDisk.Close()

	pieceSorter, err := newPieceDigestSorter(tempDir)
	if err != nil {
		return nil, err
	}
	defer pieceSorter.Close()

	treeSorter, err := newPathKindSorter(tempDir)
	if err != nil {
		return nil, err
	}
	defer treeSorter.Close()

	hardEdges, err := newStrPairSorter(tempDir)
	if err != nil {
		return nil, err
	}
	defer hardEdges.Close()
	var hardEdgeCount int64

	var (
		matchedFiles      []matchedStreamFile
		keptFiles         = map[string]bool{}
		meta              = map[string]metaEntry{}
		keepLinks         = runtime.GOOS != "windows"
		keptSkippedLinks  []string
		skippedLinksCount int
	)
	recordSkippedLink := func(p string) {
		skippedLinksCount++
		if len(keptSkippedLinks) < MaxLeftOffPaths {
			keptSkippedLinks = append(keptSkippedLinks, p)
		}
	}
	putMeta := func(e metaEntry) error {
		if _, dup := meta[e.Path]; dup {
			return fmt.Errorf("metadata: %q is listed twice", e.Path)
		}
		meta[e.Path] = e
		return nil
	}

	rc, err := layout.openStream(c, cfg.Datastore, typ, id, ts)
	if err != nil {
		return nil, err
	}
	summary, readErr := newSealedStreamReader(rc).ReadAll(typ, id, ts, sealedStreamCallbacks{
		OnPiece: func(_ int64, dig [32]byte, _ int64, endOff int64) error {
			if err := pieceDisk.Append(uint64(endOff), dig); err != nil {
				return err
			}
			return pieceSorter.Add(dig, 0)
		},
		OnFile: func(_ int64, p string, size int64, sum [32]byte, startOff int64) error {
			if err := treeSorter.Add(p, pathKindFile); err != nil {
				return err
			}
			if matchesAny(p) {
				matchedFiles = append(matchedFiles, matchedStreamFile{
					Path:     p,
					Size:     size,
					SHA256:   hex.EncodeToString(sum[:]),
					StartOff: startOff,
				})
				keptFiles[p] = true
				for dir := path.Dir(p); dir != "." && dir != "/"; dir = path.Dir(dir) {
					wantedAncestors[dir] = true
				}
			}
			return nil
		},
		OnMeta: func(e metaEntry) error {
			switch e.Kind {
			case kindDir:
				if err := treeSorter.Add(e.Path, pathKindDir); err != nil {
					return err
				}
				if matchesAny(e.Path) || wantedAncestors[e.Path] {
					if err := putMeta(e); err != nil {
						return err
					}
				}
			case kindLink:
				if !keepLinks {
					if err := treeSorter.Add(e.Path, pathKindSkippedLink); err != nil {
						return err
					}
					if matchesAny(e.Path) {
						recordSkippedLink(e.Path)
					}
					return nil
				}
				if err := treeSorter.Add(e.Path, pathKindLink); err != nil {
					return err
				}
				if matchesAny(e.Path) {
					if err := putMeta(e); err != nil {
						return err
					}
				}
			default:
				if err := treeSorter.Add(e.Path, pathKindMetaFile); err != nil {
					return err
				}
				if e.Hard != "" {
					if err := treeSorter.Add(e.Path, pathKindHardFollower); err != nil {
						return err
					}
					if err := treeSorter.Add(e.Hard, pathKindHardTarget); err != nil {
						return err
					}
					if err := hardEdges.Add(e.Path, e.Hard, 0); err != nil {
						return err
					}
					hardEdgeCount++
				}
				if keptFiles[e.Path] {
					if err := putMeta(e); err != nil {
						return err
					}
				}
			}
			return nil
		},
		OnSkippedLink: func(p string) error {
			if err := treeSorter.Add(p, pathKindSkippedLink); err != nil {
				return err
			}
			if matchesAny(p) {
				recordSkippedLink(p)
			}
			return nil
		},
	})
	closeErr := rc.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err := pieceDisk.Flush(); err != nil {
		return nil, err
	}
	if err := verifyArchivePiecesInDidxParts(c, cfg.Datastore, typ, id, ts, layout.orderedDidxFiles(), pieceSorter, tempDir); err != nil {
		return nil, err
	}
	tv, err := validateSortedTreeDetailed(treeSorter, nil)
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: %w", err)
	}
	resolvedPath, err := resolveHardLinksExternal(tempDir, hardEdges, hardEdgeCount, tv.hasMultiHopHardLinks)
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: %w", err)
	}
	resolvedLeader := map[string]string{}
	if resolvedPath != "" {
		defer os.Remove(resolvedPath)
		rf, oerr := os.Open(resolvedPath)
		if oerr != nil {
			return nil, oerr
		}
		rbr := bufio.NewReaderSize(rf, 64<<10)
		var rScratch []byte
		for {
			rec, ok, rerr := readStrPairRec(rbr, &rScratch)
			if rerr != nil {
				_ = rf.Close()
				return nil, rerr
			}
			if !ok {
				break
			}
			if keptFiles[rec.k1] {
				resolvedLeader[rec.k1] = rec.k2
			}
		}
		_ = rf.Close()
	}

	hdr := summary.Header.MetaHeader
	if hdr.OS == "" && summary.Header.GOOS != "" {
		hdr.OS = summary.Header.GOOS
	}
	hdr.SkippedLinkPaths = keptSkippedLinks
	hdr.SkippedLinks = skippedLinksCount
	if len(hdr.NoAttrs) > 0 {
		var keptNoAttrs []string
		for _, na := range hdr.NoAttrs {
			for _, f := range filters {
				if matchesFilter(na, f) || matchesFilter(f, na) {
					keptNoAttrs = append(keptNoAttrs, na)
					break
				}
			}
		}
		hdr.NoAttrs = keptNoAttrs
	}

	for i, hit := range filterHit {
		if !hit {
			return nil, fmt.Errorf("no files or folders in this backup matched -path %q", opts.Paths[i])
		}
	}

	// Prune ancestor directories that were only pre-populated from filter prefixes
	// (e.g. when -path dir/bad:sym on Windows matched only a skipped symlink).
	matchesAnyReadOnly := func(target string) bool {
		for _, f := range filters {
			if matchesFilter(target, f) {
				return true
			}
		}
		return false
	}
	realAncestors := map[string]bool{}
	markAncestors := func(p string) {
		for dir := path.Dir(p); dir != "." && dir != "/"; dir = path.Dir(dir) {
			realAncestors[dir] = true
		}
	}
	for _, f := range matchedFiles {
		markAncestors(f.Path)
	}
	for p, e := range meta {
		if e.Kind != kindDir || matchesAnyReadOnly(p) {
			markAncestors(p)
		}
	}
	for p, e := range meta {
		if e.Kind == kindDir && !matchesAnyReadOnly(p) && !realAncestors[p] {
			delete(meta, p)
		}
	}

	// Re-root hard-link groups whose original root leader (or intermediate link)
	// was filtered out, matching format-3 filterSealedRestore.
	newLeaderForOrig := map[string]string{}
	for _, f := range matchedFiles {
		origLead := resolvedLeader[f.Path]
		if origLead == "" {
			continue
		}
		e, ok := meta[f.Path]
		if !ok {
			continue
		}
		if keptFiles[origLead] {
			if e.Hard != origLead {
				e.Hard = origLead
				meta[f.Path] = e
			}
			continue
		}
		if promoted, exists := newLeaderForOrig[origLead]; exists {
			e.Hard = promoted
		} else {
			newLeaderForOrig[origLead] = f.Path
			e.Hard = ""
		}
		meta[f.Path] = e
	}

	files := make([]restoreFile, len(matchedFiles))
	for i, f := range matchedFiles {
		files[i] = restoreFile{rel: f.Path}
	}
	plan, err := planRestore(files, meta, keepLinks)
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: %w", err)
	}

	src := newStreamFilteredRestoreSource(c, cfg.Datastore, layout.key, pieceDisk, matchedFiles)
	prep := &preparedRestore{
		timestamp:       ts,
		backupType:      typ,
		manifest:        layout.manifest,
		verified:        true,
		files:           files,
		hdr:             hdr,
		meta:            meta,
		plan:            plan,
		metaProblems:    matchMetaAndFiles(files, meta),
		streamWriteFile: src.streamWriteFile,
		sameFileContent: src.sameFileContent,
	}
	return restorePrepared(cfg, c, id, prep, opts.Dest, log)
}

type streamFilteredRestoreSource struct {
	cache     *sealedPieceCache
	pieceDisk *sealedPieceIndexDisk
	files     []matchedStreamFile
	fileIndex map[string]int
}

func newStreamFilteredRestoreSource(c *client, datastore string, key chunkfmt.SealKey, pieceDisk *sealedPieceIndexDisk, files []matchedStreamFile) *streamFilteredRestoreSource {
	s := &streamFilteredRestoreSource{
		cache:     newSealedPieceCache(c, datastore, key, sealedPieceCacheCap),
		pieceDisk: pieceDisk,
		files:     files,
		fileIndex: make(map[string]int, len(files)),
	}
	for i, f := range files {
		s.fileIndex[f.Path] = i
	}
	return s
}

func (s *streamFilteredRestoreSource) sameFileContent(a, b string) bool {
	ia, okA := s.fileIndex[a]
	ib, okB := s.fileIndex[b]
	if !okA || !okB {
		return false
	}
	fa, fb := s.files[ia], s.files[ib]
	return fa.Size == fb.Size && fa.SHA256 == fb.SHA256
}

func (s *streamFilteredRestoreSource) streamWriteFile(rel string, w io.Writer) (int64, error) {
	idx, ok := s.fileIndex[rel]
	if !ok {
		return 0, fmt.Errorf("file %q not found in sealed archive", rel)
	}
	f := s.files[idx]
	return streamSealedFileBody(w, f.StartOff, f.Size, f.SHA256, s.pieceDisk, s.cache)
}
