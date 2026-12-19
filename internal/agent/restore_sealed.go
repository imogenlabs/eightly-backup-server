package agent

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// ErrSealKeyRequired is returned when a format-3 (sealed) backup is opened
// without a sealing password or recovery key. The CLI exits 2 on this error.
var ErrSealKeyRequired = errors.New("this backup is sealed; pass -seal-password-file, -seal-recovery-key, or set EBS_SEAL_PASSWORD")

const (
	errWrongSealKeyText = "the password or recovery key does not open this backup"

	maxSealedHeaderDownload = 64 << 10    // 64 KiB
	maxSealedPartDownload   = 64<<20 + 28 // 64 MiB + 12-byte nonce + 16-byte GCM tag
	maxSealedPieceDownload  = 4 << 20     // 4 MiB
	sealedPieceCacheCap     = 4           // small cache of opened pieces (<= 16 MiB)
	emptyFileSHA256         = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// RestoreOptions configures a Restore run beyond Config, including optional
// -path filters for sealed backups.
type RestoreOptions struct {
	Timestamp string
	Dest      string
	Paths     []string
}

// RestoreWithOptions restores a snapshot with the given options. For sealed
// backups (path_format 3 or 4), opts.Paths may restrict the restore to chosen
// files or folders.
func RestoreWithOptions(cfg Config, opts RestoreOptions, log func(string)) (*RestoreResult, error) {
	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	c := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	manifest, ts, ms, err := streamAndClassifyManifest(c, cfg.Datastore, "host", id, opts.Timestamp, "")
	if err != nil {
		return nil, err
	}
	if manifest.PathFormat == chunkfmt.PathFormatSealedStream {
		if !hasSealKeySource(cfg) {
			_ = ms.Close()
			return nil, ErrSealKeyRequired
		}
		if err := ms.materializeSealedFiles(manifest); err != nil {
			return nil, err
		}
		return restoreSealedStream(c, cfg, "host", id, ts, manifest, opts, log)
	}
	if manifest.PathFormat == chunkfmt.PathFormatSealed {
		if !hasSealKeySource(cfg) {
			_ = ms.Close()
			return nil, ErrSealKeyRequired
		}
		if err := ms.materializeSealedFiles(manifest); err != nil {
			return nil, err
		}
		prep, err := prepareAnyRestoreWithManifest(c, cfg, id, ts, manifest, runtime.GOOS != "windows", opts.Paths, "restore")
		if err != nil {
			return nil, err
		}
		return restorePrepared(cfg, c, id, prep, opts.Dest, log)
	}
	if ms.firstSealed != nil {
		fn := ms.firstSealed.Filename
		_ = ms.Close()
		return nil, fmt.Errorf("refusing to restore: manifest contains sealed backup file %q under path format %d", fn, manifest.PathFormat)
	}
	if hasSealKeySource(cfg) {
		_ = ms.Close()
		return nil, unsealedBackupWithKeyErr(cfg, "restore")
	}
	if len(opts.Paths) > 0 {
		_ = ms.Close()
		return nil, errors.New("-path is only supported when restoring a sealed backup")
	}
	return restoreUnsealedStream(c, cfg, "host", id, ts, manifest, ms, opts.Dest, log)
}

type openedSealedBackup struct {
	key        chunkfmt.SealKey
	keyUsed    string // "password" or "recovery_key"
	header     chunkfmt.SealHeader
	archive    *sealedArchive
	ranges     [][]pieceRange
	meta       map[string]metaEntry
	hdr        metaHeader
	manifest   *chunkfmt.Manifest
	timestamp  string
	backupType string
}

// resolveSnapshotManifest resolves timestamp (default latest) and fetches the
// snapshot's manifest.
func resolveSnapshotManifest(c *client, datastore, typ, id, ts string) (*chunkfmt.Manifest, string, error) {
	return resolveSnapshotManifestForSealed(c, datastore, typ, id, ts, false)
}

// resolveSnapshotManifestForSealed resolves timestamp (default latest) and
// streams the snapshot's manifest. When sealedOnly is true (caller only accepts
// sealed backups), non-sealed entries are filtered out on the fly instead of
// being buffered in RAM.
func resolveSnapshotManifestForSealed(c *client, datastore, typ, id, ts string, sealedOnly bool) (*chunkfmt.Manifest, string, error) {
	if ts == "" {
		snaps, err := c.ListSnapshots(datastore, typ, id)
		if err != nil {
			return nil, "", fmt.Errorf("list snapshots: %w", err)
		}
		if len(snaps) == 0 {
			return nil, "", fmt.Errorf("no snapshots for %s/%s", typ, id)
		}
		ts = snaps[len(snaps)-1]
	}
	if !sealedOnly {
		manifest, err := c.GetManifest(datastore, typ, id, ts)
		if err != nil {
			return nil, "", fmt.Errorf("get manifest: %w", err)
		}
		return manifest, ts, nil
	}
	var (
		files          []chunkfmt.ManifestFile
		firstSealed    *chunkfmt.ManifestFile
		firstNonSealed *chunkfmt.ManifestFile
	)
	manifest, err := c.StreamManifest(datastore, typ, id, ts, func(mf chunkfmt.ManifestFile) error {
		if !chunkfmt.IsSealedLayoutName(mf.Filename) {
			if firstNonSealed == nil {
				cp := mf
				firstNonSealed = &cp
			}
			return nil
		}
		if firstSealed == nil {
			cp := mf
			firstSealed = &cp
		}
		if firstNonSealed != nil {
			return nil
		}
		files = append(files, mf)
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("get manifest: %w", err)
	}
	if !chunkfmt.IsSealedPathFormat(manifest.PathFormat) {
		if firstSealed != nil {
			manifest.Files = []chunkfmt.ManifestFile{*firstSealed}
		} else {
			manifest.Files = nil
		}
		return manifest, ts, nil
	}
	if firstNonSealed != nil {
		manifest.Files = []chunkfmt.ManifestFile{*firstNonSealed}
		return manifest, ts, nil
	}
	if len(files) > 0 {
		manifest.Files = files
	}
	return manifest, ts, nil
}

// prepareAnyRestore applies the sealed/unsealed downgrade rules first, then
// prepares either a sealed (format-3) or unsealed restore plan before dest is touched.
func prepareAnyRestore(c *client, cfg Config, id, timestamp string, keepLinks bool, paths []string, action string) (*preparedRestore, error) {
	manifest, ts, err := resolveSnapshotManifestForSealed(c, cfg.Datastore, "host", id, timestamp, hasSealKeySource(cfg))
	if err != nil {
		return nil, err
	}
	return prepareAnyRestoreWithManifest(c, cfg, id, ts, manifest, keepLinks, paths, action)
}

func prepareAnyRestoreWithManifest(c *client, cfg Config, id, ts string, manifest *chunkfmt.Manifest, keepLinks bool, paths []string, action string) (*preparedRestore, error) {
	hasKey := hasSealKeySource(cfg)

	if manifest.PathFormat != chunkfmt.PathFormatSealed {
		for _, mf := range manifest.Files {
			if chunkfmt.IsSealedLayoutName(mf.Filename) {
				return nil, fmt.Errorf("refusing to restore: manifest contains sealed backup file %q under path format %d", mf.Filename, manifest.PathFormat)
			}
		}
		if hasKey {
			return nil, unsealedBackupWithKeyErr(cfg, action)
		}
		if len(paths) > 0 {
			return nil, errors.New("-path is only supported when restoring a sealed backup")
		}
		return prepareRestoreWithManifest(c, manifest, "host", ts, prepareOptions{
			Datastore:  cfg.Datastore,
			BackupType: "host",
			BackupID:   id,
			BackupTime: ts,
			MasterKey:  cfg.MasterKey,
			KeepLinks:  keepLinks,
		})
	}

	if !hasKey {
		return nil, ErrSealKeyRequired
	}
	opened, err := openSealedBackup(c, cfg, "host", id, ts, manifest)
	if err != nil {
		return nil, err
	}

	allFiles := make([]restoreFile, len(opened.archive.Files))
	for i, f := range opened.archive.Files {
		allFiles[i] = restoreFile{rel: f.Path}
	}
	// Validate the entire archive's files and metadata with planRestore before
	// filtering or writing anything.
	fullPlan, err := planRestore(allFiles, opened.meta, keepLinks)
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: %w", err)
	}

	files := allFiles
	meta := opened.meta
	hdr := opened.hdr
	plan := fullPlan
	if len(paths) > 0 {
		files, meta, hdr, err = filterSealedRestore(allFiles, opened.meta, opened.hdr, fullPlan, paths)
		if err != nil {
			return nil, err
		}
		plan, err = planRestore(files, meta, keepLinks)
		if err != nil {
			return nil, fmt.Errorf("refusing to restore: %w", err)
		}
	}

	src := newSealedRestoreSource(c, cfg.Datastore, opened, plan)
	return &preparedRestore{
		timestamp:    ts,
		backupType:   "host",
		manifest:     manifest,
		verified:     true, // authenticated by the owner's sealing key
		files:        files,
		hdr:          hdr,
		meta:         meta,
		plan:         plan,
		metaProblems: matchMetaAndFiles(files, meta),
		sealed:       opened,
		sealedSrc:    src,
		fetch:        src.fetch,
		getIndex:     src.getIndex,
	}, nil
}

// openSealedBackup validates a format-3 manifest layout, downloads and parses
// seal.blob, opens and decodes the sealed archive, checks every piece id
// against seal\pieces.didx, and computes fileRanges.
func openSealedBackup(c *client, cfg Config, typ, id, ts string, manifest *chunkfmt.Manifest) (*openedSealedBackup, error) {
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

	// Validate the format-3 manifest file set: seal.blob, seal\pieces.didx, and
	// seal-archive-0001..N, nothing else and no duplicates.
	var (
		headerFile chunkfmt.ManifestFile
		indexFile  chunkfmt.ManifestFile
		hasHeader  bool
		hasIndex   bool
		partFiles  = map[int]chunkfmt.ManifestFile{}
		seenNames  = map[string]bool{}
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
		case mf.Filename == chunkfmt.SealIndexFile:
			indexFile = mf
			hasIndex = true
		default:
			n, ok := chunkfmt.SealArchivePartIndex(mf.Filename)
			if !ok {
				return nil, fmt.Errorf("refusing to restore: sealed manifest contains unexpected file %q", mf.Filename)
			}
			partFiles[n] = mf
		}
	}
	if !hasHeader || !hasIndex || len(partFiles) == 0 {
		return nil, errors.New("refusing to restore: sealed manifest is missing required sealed backup files")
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

	archiveJSON, err := chunkfmt.OpenArchive(k, headerBytes, func(i int) ([]byte, error) {
		mf := partFiles[i]
		data, ferr := c.GetFileCapped(cfg.Datastore, typ, id, ts, mf.Filename, maxSealedPartDownload)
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

	archive, meta, err := decodeSealedArchive(archiveJSON, typ, id, ts)
	if err != nil {
		return nil, err
	}

	// Verify every piece id referenced by the archive is listed in seal\pieces.didx,
	// streaming the index without a whole-file size cap.
	tempDir, err := os.MkdirTemp("", "ebs-seal-f3-didx-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tempDir)
	pieceSorter, err := newPieceDigestSorter(tempDir)
	if err != nil {
		return nil, err
	}
	defer pieceSorter.Close()
	for _, p := range archive.Pieces {
		raw, derr := hex.DecodeString(p.ID)
		if derr != nil || len(raw) != 32 {
			return nil, fmt.Errorf("refusing to restore: invalid piece id %q", p.ID)
		}
		var dig [32]byte
		copy(dig[:], raw)
		if err := pieceSorter.Add(dig, 0); err != nil {
			return nil, err
		}
	}
	if err := verifyArchivePiecesInDidxParts(c, cfg.Datastore, typ, id, ts, []chunkfmt.ManifestFile{indexFile}, pieceSorter, tempDir); err != nil {
		return nil, err
	}

	ranges, err := archive.fileRanges()
	if err != nil {
		return nil, fmt.Errorf("refusing to restore: %w", err)
	}

	metaHdr := archive.Meta.Header
	if metaHdr.OS == "" && archive.GOOS != "" {
		metaHdr.OS = archive.GOOS
	}
	return &openedSealedBackup{
		key:        k,
		keyUsed:    keyUsed,
		header:     hdr,
		archive:    archive,
		ranges:     ranges,
		meta:       meta,
		hdr:        metaHdr,
		manifest:   manifest,
		timestamp:  ts,
		backupType: typ,
	}, nil
}

func checkManifestCSum(data []byte, mf chunkfmt.ManifestFile) error {
	if mf.CSum == "" {
		return fmt.Errorf("refusing to restore: %s is missing its checksum in the backup's list of files", mf.Filename)
	}
	if int64(len(data)) != mf.Size {
		return fmt.Errorf("refusing to restore: %s size (%d) does not match the backup's list of files (%d)", mf.Filename, len(data), mf.Size)
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), mf.CSum) {
		return fmt.Errorf("refusing to restore: %s does not match the backup's list of files", mf.Filename)
	}
	return nil
}

// filterSealedRestore restricts files, meta, and a copy of allHdr (its
// skipped-link and no-attrs lists) to items matching at least one requested
// -path (exact match or inside a chosen folder), preserving ancestor folder
// metadata and re-rooting hard-link groups whose original leader was filtered
// out. A -path that names a skipped link counts as matched.
func filterSealedRestore(allFiles []restoreFile, allMeta map[string]metaEntry, allHdr metaHeader, fullPlan *restorePlan, rawPaths []string) ([]restoreFile, map[string]metaEntry, metaHeader, error) {
	filters := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		p := strings.Trim(filepath.ToSlash(raw), "/")
		if p == "" || !validRestorePath(p) {
			return nil, nil, metaHeader{}, fmt.Errorf("invalid -path %q", raw)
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

	var files []restoreFile
	keptFiles := map[string]bool{}
	for _, f := range allFiles {
		if matchesAny(f.rel) {
			files = append(files, f)
			keptFiles[f.rel] = true
		}
	}

	meta := make(map[string]metaEntry)
	for p, e := range allMeta {
		if e.Kind == kindFile && !keptFiles[p] {
			continue
		}
		if matchesAny(p) {
			meta[p] = e
		}
	}

	hdr := allHdr
	if len(allHdr.SkippedLinkPaths) > 0 {
		var keptLinks []string
		for _, p := range allHdr.SkippedLinkPaths {
			if matchesAny(p) {
				keptLinks = append(keptLinks, p)
			}
		}
		hdr.SkippedLinkPaths = keptLinks
		hdr.SkippedLinks = len(keptLinks)
	} else {
		hdr.SkippedLinkPaths = nil
		hdr.SkippedLinks = 0
	}

	if len(allHdr.NoAttrs) > 0 {
		var keptNoAttrs []string
		for _, na := range allHdr.NoAttrs {
			for _, f := range filters {
				if matchesFilter(na, f) || matchesFilter(f, na) {
					keptNoAttrs = append(keptNoAttrs, na)
					break
				}
			}
		}
		hdr.NoAttrs = keptNoAttrs
	} else {
		hdr.NoAttrs = nil
	}

	for i, hit := range filterHit {
		if !hit {
			return nil, nil, metaHeader{}, fmt.Errorf("no files or folders in this backup matched -path %q", rawPaths[i])
		}
	}

	// Preserve ancestor folder metadata for every matched item.
	for _, f := range files {
		for dir := path.Dir(f.rel); dir != "."; dir = path.Dir(dir) {
			if e, ok := allMeta[dir]; ok && e.Kind == kindDir {
				meta[dir] = e
			}
		}
	}
	for p := range meta {
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if e, ok := allMeta[dir]; ok && e.Kind == kindDir {
				meta[dir] = e
			}
		}
	}

	// Re-root hard-link groups when a group's original leader (or an
	// intermediate link in its chain) was filtered out.
	newLeaderForOrig := map[string]string{}
	for _, f := range files {
		origLead := fullPlan.leaderOf[f.rel]
		if origLead == "" {
			continue
		}
		e, ok := meta[f.rel]
		if !ok {
			continue
		}
		if keptFiles[origLead] {
			if e.Hard != origLead {
				e.Hard = origLead
				meta[f.rel] = e
			}
			continue
		}
		if promoted, exists := newLeaderForOrig[origLead]; exists {
			e.Hard = promoted
		} else {
			newLeaderForOrig[origLead] = f.rel
			e.Hard = ""
		}
		meta[f.rel] = e
	}

	return files, meta, hdr, nil
}

// sealedPieceCache keeps a small LRU of opened sealed pieces so adjacent files
// sharing a piece do not re-fetch and re-open it.
type sealedPieceCache struct {
	c         *client
	datastore string
	key       chunkfmt.SealKey
	cap       int
	entries   []cachedPiece
}

type cachedPiece struct {
	id   string
	data []byte
}

func newSealedPieceCache(c *client, datastore string, key chunkfmt.SealKey, capacity int) *sealedPieceCache {
	if capacity < 1 {
		capacity = sealedPieceCacheCap
	}
	return &sealedPieceCache{c: c, datastore: datastore, key: key, cap: capacity}
}

// sealedDataError marks a genuine backup/data integrity error (missing 404
// piece, server-reported damaged chunk, bad ciphertext/size/hash/range) as
// distinct from transient transport or 5xx server failures.
type sealedDataError struct{ err error }

func (e sealedDataError) Error() string { return e.err.Error() }
func (e sealedDataError) Unwrap() error { return e.err }

func isSealedDataErr(err error) bool {
	var de sealedDataError
	return errors.As(err, &de)
}

// isDamagedChunkHTTPError reports whether an HTTP 500 error from the chunk
// reader explicitly reports on-disk chunk corruption, as opposed to a generic
// or transient server failure.
func isDamagedChunkHTTPError(err *httpStatusError) bool {
	if err == nil || err.StatusCode != http.StatusInternalServerError {
		return false
	}
	msg := err.Body
	var env struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if json.Unmarshal([]byte(err.Body), &env) == nil && !env.Success && env.Error != "" {
		msg = env.Error
	}
	return strings.HasPrefix(msg, "chunk ") && strings.Contains(msg, " is damaged")
}

func (pc *sealedPieceCache) get(pieceID string, expectedSize int64) ([]byte, error) {
	for i, e := range pc.entries {
		if e.id == pieceID {
			if i > 0 {
				copy(pc.entries[1:i+1], pc.entries[0:i])
				pc.entries[0] = e
			}
			if int64(len(e.data)) != expectedSize {
				return nil, sealedDataError{fmt.Errorf("piece %s opened to %d bytes, archive records %d", pieceID[:12], len(e.data), expectedSize)}
			}
			return e.data, nil
		}
	}
	sealed, err := pc.c.GetChunkCapped(pc.datastore, pieceID, maxSealedPieceDownload)
	if err != nil {
		var statusErr *httpStatusError
		if (errors.As(err, &statusErr) && (statusErr.StatusCode == http.StatusNotFound || isDamagedChunkHTTPError(statusErr))) || errors.Is(err, errResponseTooLarge) {
			return nil, sealedDataError{err}
		}
		return nil, err
	}
	plain, err := chunkfmt.OpenPiece(pc.key, pieceID, sealed)
	if err != nil {
		return nil, sealedDataError{err}
	}
	if int64(len(plain)) != expectedSize {
		return nil, sealedDataError{fmt.Errorf("piece %s opened to %d bytes, archive records %d", pieceID[:12], len(plain), expectedSize)}
	}
	if len(pc.entries) >= pc.cap {
		pc.entries = pc.entries[:pc.cap-1]
	}
	pc.entries = append([]cachedPiece{{id: pieceID, data: plain}}, pc.entries...)
	return plain, nil
}

// sealedRestoreSource bridges a sealed archive into restore.go's existing
// writeChunks(w, entries, fetch) pipeline using synthetic DynamicEntry digests
// decoded lazily from (fileIdx, rangeIdx).
type sealedRestoreSource struct {
	cache         *sealedPieceCache
	archive       *sealedArchive
	ranges        [][]pieceRange
	fileIndex     map[string]int
	plan          *restorePlan
	activeHash    map[int]hash.Hash
	nextRange     map[int]int
	verifiedFiles map[int]bool
	backupErr     error
}

func (s *sealedRestoreSource) recordBackupErr(err error) error {
	if err != nil && s.backupErr == nil {
		s.backupErr = err
	}
	return err
}

func newSealedRestoreSource(c *client, datastore string, opened *openedSealedBackup, plan *restorePlan) *sealedRestoreSource {
	s := &sealedRestoreSource{
		cache:         newSealedPieceCache(c, datastore, opened.key, sealedPieceCacheCap),
		archive:       opened.archive,
		ranges:        opened.ranges,
		fileIndex:     make(map[string]int, len(opened.archive.Files)),
		plan:          plan,
		activeHash:    make(map[int]hash.Hash),
		nextRange:     make(map[int]int),
		verifiedFiles: make(map[int]bool),
	}
	for i, f := range opened.archive.Files {
		s.fileIndex[f.Path] = i
	}
	return s
}

func (s *sealedRestoreSource) entriesForFile(idx int) []chunkfmt.DynamicEntry {
	ranges := s.ranges[idx]
	entries := make([]chunkfmt.DynamicEntry, len(ranges))
	var off uint64
	for rIdx, r := range ranges {
		var dig [32]byte
		binary.BigEndian.PutUint64(dig[0:8], uint64(idx))
		binary.BigEndian.PutUint64(dig[8:16], uint64(rIdx))
		off += uint64(r.To - r.From)
		entries[rIdx] = chunkfmt.DynamicEntry{EndOffset: off, Digest: dig}
	}
	return entries
}

func (s *sealedRestoreSource) decodeRangeDigest(dig string) (fileIdx, rangeIdx int, err error) {
	if len(dig) != 64 {
		return 0, 0, fmt.Errorf("unknown sealed piece slice %s", dig)
	}
	raw, err := hex.DecodeString(dig)
	if err != nil || len(raw) != 32 {
		return 0, 0, fmt.Errorf("unknown sealed piece slice %s", dig)
	}
	for _, b := range raw[16:] {
		if b != 0 {
			return 0, 0, fmt.Errorf("unknown sealed piece slice %s", dig)
		}
	}
	fi := binary.BigEndian.Uint64(raw[0:8])
	ri := binary.BigEndian.Uint64(raw[8:16])
	if fi >= uint64(len(s.archive.Files)) || fi >= uint64(len(s.ranges)) {
		return 0, 0, fmt.Errorf("unknown sealed piece slice %s", dig)
	}
	if ri >= uint64(len(s.ranges[fi])) {
		return 0, 0, fmt.Errorf("unknown sealed piece slice %s", dig)
	}
	return int(fi), int(ri), nil
}

func (s *sealedRestoreSource) getIndex(f restoreFile) ([]chunkfmt.DynamicEntry, error) {
	idx, ok := s.fileIndex[f.rel]
	if !ok {
		return nil, s.recordBackupErr(fmt.Errorf("file %q not found in sealed archive", f.rel))
	}
	sf := s.archive.Files[idx]
	if sf.Size == 0 && sf.SHA256 != emptyFileSHA256 {
		return nil, s.recordBackupErr(fmt.Errorf("%s: empty file SHA-256 mismatch", f.rel))
	}
	// If f is a hard-link follower whose recorded size and SHA-256 match its
	// leader, return the leader's synthetic entries so restoreFollower's
	// sameChunks check sees them as identical and links them on disk.
	if s.plan != nil {
		if lead := s.plan.leaderOf[f.rel]; lead != "" {
			if leadIdx, ok := s.fileIndex[lead]; ok {
				lf := s.archive.Files[leadIdx]
				if lf.Size == sf.Size && lf.SHA256 == sf.SHA256 {
					return s.entriesForFile(leadIdx), nil
				}
			}
		}
	}
	return s.entriesForFile(idx), nil
}

func (s *sealedRestoreSource) fetch(dig string) ([]byte, error) {
	fileIdx, rangeIdx, err := s.decodeRangeDigest(dig)
	if err != nil {
		return nil, s.recordBackupErr(err)
	}
	ranges := s.ranges[fileIdx]
	r := ranges[rangeIdx]
	p := s.archive.Pieces[r.Piece]
	f := s.archive.Files[fileIdx]

	plain, err := s.cache.get(p.ID, p.Size)
	if err != nil {
		if isSealedDataErr(err) {
			return nil, s.recordBackupErr(err)
		}
		return nil, err
	}
	if r.From < 0 || r.To < r.From || r.To > int64(len(plain)) {
		return nil, s.recordBackupErr(fmt.Errorf("sealed piece range [%d:%d] out of bounds for length %d", r.From, r.To, len(plain)))
	}
	chunk := plain[r.From:r.To]

	if rangeIdx == 0 {
		s.activeHash[fileIdx] = sha256.New()
		s.nextRange[fileIdx] = 0
	}
	h := s.activeHash[fileIdx]
	if h == nil || s.nextRange[fileIdx] != rangeIdx {
		return nil, s.recordBackupErr(errors.New("out-of-order sealed piece range read"))
	}
	h.Write(chunk)
	s.nextRange[fileIdx]++

	if rangeIdx == len(ranges)-1 {
		got := hex.EncodeToString(h.Sum(nil))
		delete(s.activeHash, fileIdx)
		delete(s.nextRange, fileIdx)
		if got != f.SHA256 {
			return nil, s.recordBackupErr(errors.New("restored file contents do not match archive SHA-256"))
		}
		s.verifiedFiles[fileIdx] = true
	}
	return chunk, nil
}

// verifyFileRanges fetches and authenticates all pieces backing archive file
// fileIdx directly, used by checkSealed for hard-link followers whose own
// ranges were skipped when linking to their leader.
func (s *sealedRestoreSource) verifyFileRanges(fileIdx int) error {
	f := s.archive.Files[fileIdx]
	ranges := s.ranges[fileIdx]
	h := sha256.New()
	for _, r := range ranges {
		p := s.archive.Pieces[r.Piece]
		plain, err := s.cache.get(p.ID, p.Size)
		if err != nil {
			return err
		}
		if r.From < 0 || r.To < r.From || r.To > int64(len(plain)) {
			return sealedDataError{fmt.Errorf("sealed piece range [%d:%d] out of bounds for length %d", r.From, r.To, len(plain))}
		}
		h.Write(plain[r.From:r.To])
	}
	if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return sealedDataError{errors.New("sealed file contents do not match archive SHA-256")}
	}
	s.verifiedFiles[fileIdx] = true
	return nil
}

// sortedSealedFiles returns archive files sorted by path for deterministic output.
func sortedSealedFiles(files []sealedFile) []sealedFile {
	out := append([]sealedFile(nil), files...)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
