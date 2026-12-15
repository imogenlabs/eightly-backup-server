package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type spilledFormat4Archive struct {
	dir        string
	layout     *sealedStreamLayout
	summary    *sealedStreamSummary
	pieceDisk  *sealedPieceIndexDisk
	filesPath  string
	metaPath   string
	dirSorter  *pathKindSorter
	linksPath  string
	hardFollow map[string]string
}

func (a *spilledFormat4Archive) Close() error {
	if a == nil {
		return nil
	}
	if a.pieceDisk != nil {
		_ = a.pieceDisk.Close()
	}
	if a.dirSorter != nil {
		_ = a.dirSorter.Close()
	}
	if a.dir != "" {
		err := os.RemoveAll(a.dir)
		a.dir = ""
		return err
	}
	return nil
}

func spillAndValidateFormat4(c *client, cfg Config, typ, id, ts string, layout *sealedStreamLayout) (*spilledFormat4Archive, error) {
	dir, err := os.MkdirTemp("", "ebs-seal-restore-*")
	if err != nil {
		return nil, err
	}
	out := &spilledFormat4Archive{
		dir:        dir,
		layout:     layout,
		filesPath:  filepath.Join(dir, "files.bin"),
		metaPath:   filepath.Join(dir, "meta.bin"),
		linksPath:  filepath.Join(dir, "links.bin"),
		hardFollow: map[string]string{},
	}
	fail := func(e error) (*spilledFormat4Archive, error) {
		_ = out.Close()
		return nil, e
	}

	out.pieceDisk, err = newSealedPieceIndexDisk(dir)
	if err != nil {
		return fail(err)
	}
	pieceSorter, err := newPieceDigestSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer pieceSorter.Close()

	treeSorter, err := newPathKindSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer treeSorter.Close()

	out.dirSorter, err = newDepthPathSorter(dir)
	if err != nil {
		return fail(err)
	}

	filesF, err := os.Create(out.filesPath)
	if err != nil {
		return fail(err)
	}
	filesBW := bufio.NewWriterSize(filesF, 64<<10)

	metaF, err := os.Create(out.metaPath)
	if err != nil {
		_ = filesF.Close()
		return fail(err)
	}
	metaBW := bufio.NewWriterSize(metaF, 64<<10)

	linksF, err := os.Create(out.linksPath)
	if err != nil {
		_ = filesF.Close()
		_ = metaF.Close()
		return fail(err)
	}
	linksBW := bufio.NewWriterSize(linksF, 64<<10)

	keepLinks := runtime.GOOS != "windows"
	rc, err := layout.openStream(c, cfg.Datastore, typ, id, ts)
	if err != nil {
		_ = filesF.Close()
		_ = metaF.Close()
		_ = linksF.Close()
		return fail(err)
	}

	var fHdr [4]byte
	var fTail [48]byte
	summary, readErr := newSealedStreamReader(rc).ReadAll(typ, id, ts, sealedStreamCallbacks{
		OnPiece: func(_ int64, dig [32]byte, _ int64, endOff int64) error {
			if err := out.pieceDisk.Append(uint64(endOff), dig); err != nil {
				return err
			}
			return pieceSorter.Add(dig, 0)
		},
		OnFile: func(_ int64, p string, size int64, sum [32]byte, startOff int64) error {
			if err := treeSorter.Add(p, pathKindFile); err != nil {
				return err
			}
			if err := addParentDirs(p, func(d string) error { return out.dirSorter.Add(d, pathKindDir) }); err != nil {
				return err
			}
			binary.LittleEndian.PutUint32(fHdr[:], uint32(len(p)))
			if _, err := filesBW.Write(fHdr[:]); err != nil {
				return err
			}
			if _, err := io.WriteString(filesBW, p); err != nil {
				return err
			}
			binary.LittleEndian.PutUint64(fTail[0:8], uint64(size))
			binary.LittleEndian.PutUint64(fTail[8:16], uint64(startOff))
			copy(fTail[16:48], sum[:])
			_, err := filesBW.Write(fTail[:])
			return err
		},
		OnMeta: func(e metaEntry) error {
			raw, merr := json.Marshal(e.toWire())
			if merr != nil {
				return merr
			}
			var mHdr [4]byte
			binary.LittleEndian.PutUint32(mHdr[:], uint32(len(raw)))
			if _, err := metaBW.Write(mHdr[:]); err != nil {
				return err
			}
			if _, err := metaBW.Write(raw); err != nil {
				return err
			}
			switch e.Kind {
			case kindDir:
				if err := treeSorter.Add(e.Path, pathKindDir); err != nil {
					return err
				}
				if err := out.dirSorter.Add(e.Path, pathKindDir); err != nil {
					return err
				}
				return addParentDirs(e.Path, func(d string) error { return out.dirSorter.Add(d, pathKindDir) })
			case kindLink:
				if !keepLinks {
					return nil
				}
				if err := treeSorter.Add(e.Path, pathKindLink); err != nil {
					return err
				}
				if err := addParentDirs(e.Path, func(d string) error { return out.dirSorter.Add(d, pathKindDir) }); err != nil {
					return err
				}
				if _, err := linksBW.Write(mHdr[:]); err != nil {
					return err
				}
				_, err := linksBW.Write(raw)
				return err
			default:
				if err := treeSorter.Add(e.Path, pathKindMetaFile); err != nil {
					return err
				}
				if e.Hard != "" {
					out.hardFollow[e.Path] = e.Hard
				}
				return nil
			}
		},
	})
	closeErr := rc.Close()
	_ = filesBW.Flush()
	_ = filesF.Close()
	_ = metaBW.Flush()
	_ = metaF.Close()
	_ = linksBW.Flush()
	_ = linksF.Close()
	if readErr != nil {
		return fail(readErr)
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	if err := out.pieceDisk.Flush(); err != nil {
		return fail(err)
	}
	if err := verifyArchivePiecesInDidxParts(c, cfg.Datastore, typ, id, ts, layout.orderedDidxFiles(), pieceSorter, dir); err != nil {
		return fail(err)
	}
	if err := validateSortedTree(treeSorter); err != nil {
		return fail(fmt.Errorf("refusing to restore: %w", err))
	}
	out.summary = summary
	return out, nil
}

func restoreSealedStreamFull(c *client, cfg Config, typ, id, ts string, layout *sealedStreamLayout, dest string, log func(string)) (*RestoreResult, error) {
	spilled, err := spillAndValidateFormat4(c, cfg, typ, id, ts, layout)
	if err != nil {
		return nil, err
	}
	defer spilled.Close()
	res, _, err := executeSpilledFormat4Restore(c, cfg, id, ts, spilled, dest, log)
	return res, err
}

func executeSpilledFormat4Restore(c *client, cfg Config, id, ts string, spilled *spilledFormat4Archive, dest string, log func(string)) (*RestoreResult, bool, error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	hdr := spilled.summary.Header.MetaHeader
	if hdr.OS == "" && spilled.summary.Header.GOOS != "" {
		hdr.OS = spilled.summary.Header.GOOS
	}
	result := &RestoreResult{
		HasMetadata:  true,
		Verified:     true,
		BackupID:     id,
		BackupTime:   ts,
		SkippedLinks: hdr.SkippedLinks,
	}
	pol := newMetaPolicy(cfg, true, hdr)
	if pol.winSD {
		if err := winEnableRestorePrivilege(); err != nil {
			pol = winNoRestoreRight(pol, err)
		}
	}

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return nil, false, err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()

	if !cfg.Overwrite && spilled.summary.FileCount > 0 {
		if err := canAddWithoutReplacing(root); err != nil {
			return nil, false, fmt.Errorf("refusing to restore: this file system cannot add a file without a chance of replacing one (%v); restore into an empty folder and pass -overwrite", err)
		}
	}

	// Step 1: Create all folders parents-first (deduplicated from dirSorter).
	var lastDir string
	if err := spilled.dirSorter.Merge(func(d string, _ byte, _ uint64) error {
		if d == lastDir {
			return nil
		}
		lastDir = d
		name := filepath.FromSlash(d)
		if fi, serr := root.Lstat(name); serr == nil {
			if !fi.IsDir() {
				return fmt.Errorf("refusing to restore: %s already exists and is not a folder", d)
			}
			return nil
		}
		if err := root.Mkdir(name, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create folder %s: %w", d, err)
		}
		result.Folders++
		return nil
	}); err != nil {
		return result, false, err
	}

	hardLeader, leaderSet, err := resolveStreamHardLinks(spilled.hardFollow)
	if err != nil {
		return result, false, err
	}

	// Step 2: Stream files in piece-stream order, verifying SHA-256 of every file.
	cache := newSealedPieceCache(c, cfg.Datastore, spilled.layout.key, sealedPieceCacheCap)
	filesF, err := os.Open(spilled.filesPath)
	if err != nil {
		return result, false, err
	}
	defer filesF.Close()
	fbr := bufio.NewReaderSize(filesF, 64<<10)

	type streamLeaderMeta struct {
		size    int64
		wantSum string
	}
	type deferredHardLink struct {
		rel      string
		lead     string
		size     int64
		startOff int64
		wantSum  string
	}
	leaderInfo := make(map[string]streamLeaderMeta, len(leaderSet))
	var deferredLinks []deferredHardLink

	var (
		lenBuf  [4]byte
		fTail   [48]byte
		scratch []byte
	)
	for i := int64(0); i < spilled.summary.FileCount; i++ {
		if _, err := io.ReadFull(fbr, lenBuf[:]); err != nil {
			return result, false, err
		}
		pLen := binary.LittleEndian.Uint32(lenBuf[:])
		if cap(scratch) < int(pLen) {
			scratch = make([]byte, pLen)
		}
		pBytes := scratch[:pLen]
		if _, err := io.ReadFull(fbr, pBytes); err != nil {
			return result, false, err
		}
		if _, err := io.ReadFull(fbr, fTail[:]); err != nil {
			return result, false, err
		}
		rel := string(pBytes)
		size := int64(binary.LittleEndian.Uint64(fTail[0:8]))
		startOff := int64(binary.LittleEndian.Uint64(fTail[8:16]))
		wantSum := hex.EncodeToString(fTail[16:48])
		if size == 0 && wantSum != emptyFileSHA256 {
			return result, true, fmt.Errorf("%s: empty file SHA-256 mismatch", rel)
		}
		if lead, isFollower := hardLeader[rel]; isFollower {
			deferredLinks = append(deferredLinks, deferredHardLink{
				rel:      rel,
				lead:     lead,
				size:     size,
				startOff: startOff,
				wantSum:  wantSum,
			})
			continue
		}

		name := filepath.FromSlash(rel)
		if !cfg.Overwrite {
			if _, serr := root.Lstat(name); serr == nil {
				return result, false, fmt.Errorf("refusing to restore: %s already exists (pass -overwrite to replace)", rel)
			}
		}

		slices, err := spilled.pieceDisk.LookupRange(startOff, size)
		if err != nil {
			return result, true, fmt.Errorf("%s: %w", rel, err)
		}

		if err := writeStreamedSealedFile(root, name, rel, size, wantSum, slices, cache, cfg.Overwrite); err != nil {
			return result, isSealedDataErr(err), fmt.Errorf("%s: %w", rel, err)
		}
		if leaderSet[rel] {
			leaderInfo[rel] = streamLeaderMeta{size: size, wantSum: wantSum}
			result.note(root, name)
		}
		result.BytesWritten += size
		result.Files++
		logf("restored %s", rel)
	}

	// Step 2b: Restore hard-link followers by linking to their published leader.
	linkedFollowers := make(map[string]bool, len(deferredLinks))
	for _, df := range deferredLinks {
		li, ok := leaderInfo[df.lead]
		if !ok {
			return result, false, fmt.Errorf("refusing to restore: %q is a hard link to %q, which is not a file in the backup", df.rel, df.lead)
		}
		name := filepath.FromSlash(df.rel)
		before, lerr := root.Lstat(name)
		if lerr == nil {
			if !cfg.Overwrite {
				return result, false, fmt.Errorf("refusing to restore: %s already exists (pass -overwrite to replace)", df.rel)
			}
		} else {
			before = nil
		}
		if li.size == df.size && li.wantSum == df.wantSum {
			err := linkToLeader(root, df.rel, df.lead, before, cfg.Overwrite, result)
			if err == nil {
				result.HardLinks++
				result.Files++
				linkedFollowers[df.rel] = true
				logf("restored %s", df.rel)
				continue
			}
			if errors.Is(err, errNoHardLink) {
				result.Unlinked++
				result.leftOff(LeftHardLinks, df.rel)
			} else {
				return result, false, fmt.Errorf("%s: %w", df.rel, err)
			}
		}
		slices, err := spilled.pieceDisk.LookupRange(df.startOff, df.size)
		if err != nil {
			return result, true, fmt.Errorf("%s: %w", df.rel, err)
		}
		if err := writeStreamedSealedFile(root, name, df.rel, df.size, df.wantSum, slices, cache, cfg.Overwrite); err != nil {
			return result, isSealedDataErr(err), fmt.Errorf("%s: %w", df.rel, err)
		}
		result.BytesWritten += df.size
		result.Files++
		logf("restored %s", df.rel)
	}

	// Step 3: Restore symbolic links (on Unix).
	if runtime.GOOS != "windows" {
		linksF, err := os.Open(spilled.linksPath)
		if err != nil {
			return result, false, err
		}
		defer linksF.Close()
		lbr := bufio.NewReaderSize(linksF, 64<<10)
		for {
			_, rerr := io.ReadFull(lbr, lenBuf[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return result, false, rerr
			}
			mLen := binary.LittleEndian.Uint32(lenBuf[:])
			if cap(scratch) < int(mLen) {
				scratch = make([]byte, mLen)
			}
			mBytes := scratch[:mLen]
			if _, err := io.ReadFull(lbr, mBytes); err != nil {
				return result, false, err
			}
			var e metaEntry
			if err := json.Unmarshal(mBytes, &e); err != nil {
				return result, false, err
			}
			e = e.fromWire()
			name := filepath.FromSlash(e.Path)
			if cfg.Overwrite {
				_ = root.Remove(name)
			}
			if err := root.Symlink(e.Target, name); err != nil {
				return result, false, fmt.Errorf("restore symlink %s: %w", e.Path, err)
			}
			result.Links++
		}
	}

	// Step 4: Apply file and folder metadata streaming from meta.bin.
	if err := applySpilledMetadata(root, spilled.metaPath, pol, linkedFollowers, result); err != nil {
		return result, false, err
	}

	return result, false, nil
}

func writeStreamedSealedFile(root *os.Root, name, rel string, size int64, wantSHA256 string, slices []streamPieceSlice, cache *sealedPieceCache, overwrite bool) error {
	dir := filepath.Dir(name)
	tmpName := filepath.Join(dir, fmt.Sprintf(".ebs-tmp-%d", time.Now().UnixNano()))
	if dir == "." {
		tmpName = fmt.Sprintf(".ebs-tmp-%d", time.Now().UnixNano())
	}
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	removed := false
	defer func() {
		if !removed {
			_ = root.Remove(tmpName)
		}
	}()

	h := sha256.New()
	var written int64
	for _, sl := range slices {
		plain, gerr := cache.get(sl.PieceID, sl.PieceSize)
		if gerr != nil {
			_ = f.Close()
			return gerr
		}
		if sl.From < 0 || sl.To < sl.From || sl.To > int64(len(plain)) {
			_ = f.Close()
			return sealedDataError{fmt.Errorf("sealed piece range [%d:%d] out of bounds for length %d", sl.From, sl.To, len(plain))}
		}
		chunk := plain[sl.From:sl.To]
		n, werr := f.Write(chunk)
		if werr != nil {
			_ = f.Close()
			return werr
		}
		h.Write(chunk[:n])
		written += int64(n)
	}
	if err := f.Close(); err != nil {
		return err
	}
	if written != size || hex.EncodeToString(h.Sum(nil)) != wantSHA256 {
		return sealedDataError{errors.New("restored file contents do not match archive SHA-256")}
	}
	if overwrite {
		if err := root.Rename(tmpName, name); err != nil {
			return err
		}
	} else {
		if err := renameNoReplace(root, tmpName, name); err != nil {
			return err
		}
	}
	removed = true
	return nil
}

type dirMetaOffset struct {
	depth int
	off   int64
}

func resolveStreamHardLinks(hardFollow map[string]string) (map[string]string, map[string]bool, error) {
	if len(hardFollow) == 0 {
		return nil, nil, nil
	}
	leaderOf := make(map[string]string, len(hardFollow))
	leaders := make(map[string]bool)
	for p := range hardFollow {
		seen := map[string]bool{p: true}
		cur := hardFollow[p]
		for cur != "" {
			if seen[cur] {
				return nil, nil, fmt.Errorf("refusing to restore: hard link cycle involving %q", p)
			}
			seen[cur] = true
			next, hasNext := hardFollow[cur]
			if !hasNext || next == "" {
				break
			}
			cur = next
		}
		leaderOf[p] = cur
		leaders[cur] = true
	}
	return leaderOf, leaders, nil
}

func applySpilledMetadata(root *os.Root, metaPath string, pol metaPolicy, linkedFollowers map[string]bool, res *RestoreResult) error {
	f, err := os.Open(metaPath)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	var lenBuf [4]byte
	var scratch []byte

	var dirOffsets []dirMetaOffset
	var curOff int64
	for {
		_, rerr := io.ReadFull(br, lenBuf[:])
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
		mLen := binary.LittleEndian.Uint32(lenBuf[:])
		if cap(scratch) < int(mLen) {
			scratch = make([]byte, mLen)
		}
		mBytes := scratch[:mLen]
		if _, err := io.ReadFull(br, mBytes); err != nil {
			return err
		}
		recOff := curOff
		curOff += 4 + int64(mLen)

		var e metaEntry
		if err := json.Unmarshal(mBytes, &e); err != nil {
			return err
		}
		e = e.fromWire()
		switch e.Kind {
		case kindFile:
			if linkedFollowers[e.Path] {
				continue
			}
			applyOneStreamMeta(root, e, pol, res)
		case kindDir:
			dirOffsets = append(dirOffsets, dirMetaOffset{depth: strings.Count(e.Path, "/"), off: recOff})
		}
	}

	sortDirOffsetsDesc(dirOffsets)
	for _, do := range dirOffsets {
		if _, err := f.ReadAt(lenBuf[:], do.off); err != nil {
			return err
		}
		mLen := binary.LittleEndian.Uint32(lenBuf[:])
		if cap(scratch) < int(mLen) {
			scratch = make([]byte, mLen)
		}
		mBytes := scratch[:mLen]
		if _, err := f.ReadAt(mBytes, do.off+4); err != nil {
			return err
		}
		var e metaEntry
		if err := json.Unmarshal(mBytes, &e); err != nil {
			return err
		}
		e = e.fromWire()
		applyOneStreamMeta(root, e, pol, res)
	}
	return nil
}

func sortDirOffsetsDesc(s []dirMetaOffset) {
	n := len(s)
	sift := func(i, n int) {
		for {
			l := 2*i + 1
			if l >= n {
				break
			}
			smallest := l
			if r := l + 1; r < n && s[r].depth < s[l].depth {
				smallest = r
			}
			if s[i].depth <= s[smallest].depth {
				break
			}
			s[i], s[smallest] = s[smallest], s[i]
			i = smallest
		}
	}
	for i := n/2 - 1; i >= 0; i-- {
		sift(i, n)
	}
	for i := n - 1; i > 0; i-- {
		s[0], s[i] = s[i], s[0]
		sift(0, i)
	}
}

func applyOneStreamMeta(root *os.Root, e metaEntry, pol metaPolicy, res *RestoreResult) {
	name := filepath.FromSlash(e.Path)
	if runtime.GOOS == "windows" {
		if e.MTime != 0 {
			t := time.Unix(0, e.MTime)
			_ = root.Chtimes(name, t, t)
		}
		return
	}
	if pol.owner && e.UID != nil && e.GID != nil {
		_ = root.Chown(name, *e.UID, *e.GID)
	}
	if pol.perms && e.Mode != nil {
		mode := *e.Mode
		if !pol.owner {
			mode &^= 0o6000
		}
		_ = root.Chmod(name, goMode(mode))
	}
	if e.MTime != 0 {
		t := time.Unix(0, e.MTime)
		_ = root.Chtimes(name, t, t)
	}
}

// checkSealedStream runs ebs-agent check on a format-4 sealed backup using
// bounded memory: restores to scratch, streams files.bin and meta.bin to verify
// every restored file and metadata entry, removes scratch, and posts a signed
// recovery check report with no file paths.
func checkSealedStream(c *client, restoreCfg, cfg Config, opts CheckOptions, id, ts string, manifest *chunkfmt.Manifest, start time.Time, log func(string)) (*CheckResult, error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	layout, err := validateSealedStreamLayout(c, cfg, "host", id, ts, manifest)
	if err != nil {
		return nil, err
	}
	spilled, err := spillAndValidateFormat4(c, cfg, "host", id, ts, layout)
	if err != nil {
		return nil, err
	}
	defer spilled.Close()

	manifestSHA256, manifestHashErr := fetchSealedManifestSHA256(c, cfg.Datastore, "host", id, ts, cfg.MasterKey, manifest)

	probeDir, err := scratchProbeDir(opts.Scratch)
	if err != nil {
		return nil, fmt.Errorf("check scratch folder: %w", err)
	}
	freeBytes, err := diskFreeBytes(probeDir)
	if err != nil {
		return nil, fmt.Errorf("check free space in %s: %w", probeDir, err)
	}
	entries := uint64(spilled.summary.MetaCount)
	if n := uint64(spilled.summary.FileCount); n > entries {
		entries = n
	}
	neededBytes := requiredScratchBytes(uint64(spilled.summary.TotalBytes))
	if overhead := entries * scratchBytesPerEntry; neededBytes > ^uint64(0)-overhead {
		neededBytes = ^uint64(0)
	} else {
		neededBytes += overhead
	}
	if freeBytes < neededBytes {
		return nil, fmt.Errorf("not enough free space in %s: need %s (%s backup plus 10%% headroom and room for %d files and folders), only %s available",
			probeDir, formatBytesPlain(neededBytes), formatBytesPlain(uint64(spilled.summary.TotalBytes)), entries, formatBytesPlain(freeBytes))
	}
	if freeInodes, known, ierr := diskFreeInodes(probeDir); ierr != nil {
		return nil, fmt.Errorf("check free inodes in %s: %w", probeDir, ierr)
	} else if needInodes := entries + entries/10 + 1; known && freeInodes < needInodes {
		return nil, fmt.Errorf("not enough free inodes in %s: the check restores %d files and folders and needs %d free, only %d available",
			probeDir, entries, needInodes, freeInodes)
	}

	if opts.Scratch != "" {
		if err := os.MkdirAll(opts.Scratch, 0o700); err != nil {
			return nil, fmt.Errorf("create scratch folder %s: %w", opts.Scratch, err)
		}
	}
	scratchDir, err := os.MkdirTemp(opts.Scratch, "ebs-check-*")
	if err != nil {
		return nil, fmt.Errorf("create scratch folder: %w", err)
	}
	cleaned := opts.Keep
	cleanup := func() error {
		if cleaned {
			return nil
		}
		cleaned = true
		if rerr := removeScratch(scratchDir); rerr != nil {
			logf("could not remove scratch folder %s: %v", scratchDir, rerr)
			return fmt.Errorf("could not remove scratch folder %s, which holds restored files: %w", scratchDir, rerr)
		}
		return nil
	}
	defer func() { _ = cleanup() }()

	openedStub := &openedSealedBackup{key: layout.key, keyUsed: layout.keyUsed}

	restoreRes, isDataErr, rerr := executeSpilledFormat4Restore(c, restoreCfg, id, ts, spilled, scratchDir, log)
	if rerr != nil {
		if !isDataErr {
			logf("sealed check could not complete: %v", rerr)
			return nil, rerr
		}
		logf("sealed check restore failed: %v", rerr)
		var checkedFiles, bytesWritten, leftOff int64
		if restoreRes != nil {
			checkedFiles = int64(restoreRes.Files)
			bytesWritten = restoreRes.BytesWritten
			leftOff = int64(restoreRes.LeftOffTotal())
		}
		if checkedFiles < spilled.summary.FileCount {
			checkedFiles++
		}
		res := &CheckResult{
			BackupID:     id,
			BackupTime:   ts,
			ScratchDir:   scratchDir,
			Kept:         opts.Keep,
			FilesChecked: checkedFiles,
			FilesTotal:   spilled.summary.FileCount,
			BytesChecked: bytesWritten,
			Duration:     time.Since(start),
			Outcome:      DryRunFailed,
			FailedPaths:  nil,
			FailedCount:  1,
			LeftOffCount: leftOff,
			Summary:      sealedAgentCheckSummary(DryRunFailed, spilled.summary.FileCount, 1),
			Restore:      restoreRes,
		}
		res.CleanupErr = cleanup()
		res.ReportErr = reportSealedUnlessLeftBehind(c, cfg, id, ts, manifestSHA256, manifestHashErr, openedStub, res)
		return res, nil
	}

	if runtime.GOOS != "windows" {
		grantOwnerRead(scratchDir)
	}
	root, err := os.OpenRoot(scratchDir)
	if err != nil {
		return nil, fmt.Errorf("open scratch folder for verification: %w", err)
	}
	defer root.Close()

	var failedCount int64
	var bytesVerified int64

	filesF, err := os.Open(spilled.filesPath)
	if err != nil {
		return nil, err
	}
	fbr := bufio.NewReaderSize(filesF, 64<<10)
	var lenBuf [4]byte
	var fTail [48]byte
	var scratch []byte
	for i := int64(0); i < spilled.summary.FileCount; i++ {
		if _, err := io.ReadFull(fbr, lenBuf[:]); err != nil {
			_ = filesF.Close()
			return nil, err
		}
		pLen := binary.LittleEndian.Uint32(lenBuf[:])
		if cap(scratch) < int(pLen) {
			scratch = make([]byte, pLen)
		}
		pBytes := scratch[:pLen]
		if _, err := io.ReadFull(fbr, pBytes); err != nil {
			_ = filesF.Close()
			return nil, err
		}
		if _, err := io.ReadFull(fbr, fTail[:]); err != nil {
			_ = filesF.Close()
			return nil, err
		}
		sf := sealedFile{
			Path:   string(pBytes),
			Size:   int64(binary.LittleEndian.Uint64(fTail[0:8])),
			SHA256: hex.EncodeToString(fTail[16:48]),
		}
		n, verr := verifySealedRestoredFile(root, sf)
		if verr != nil {
			failedCount++
			logf("check failed for %s: %v", sf.Path, verr)
			continue
		}
		bytesVerified += n
	}
	_ = filesF.Close()

	metaF, err := os.Open(spilled.metaPath)
	if err != nil {
		return nil, err
	}
	mbr := bufio.NewReaderSize(metaF, 64<<10)
	for {
		_, rerr := io.ReadFull(mbr, lenBuf[:])
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = metaF.Close()
			return nil, rerr
		}
		mLen := binary.LittleEndian.Uint32(lenBuf[:])
		if cap(scratch) < int(mLen) {
			scratch = make([]byte, mLen)
		}
		mBytes := scratch[:mLen]
		if _, err := io.ReadFull(mbr, mBytes); err != nil {
			_ = metaF.Close()
			return nil, err
		}
		var e metaEntry
		if err := json.Unmarshal(mBytes, &e); err != nil {
			_ = metaF.Close()
			return nil, err
		}
		e = e.fromWire()
		if merr := verifyRestoredMetaType(root, e); merr != nil {
			failedCount++
			logf("metadata check failed for %s: %v", e.Path, merr)
		}
	}
	_ = metaF.Close()

	leftOffCount := int64(restoreRes.LeftOffTotal())
	outcome := DryRunAllCameBack
	switch {
	case failedCount > 0:
		outcome = DryRunFailed
	case leftOffCount > 0:
		outcome = DryRunLeftOff
	}

	res := &CheckResult{
		BackupID:     id,
		BackupTime:   ts,
		ScratchDir:   scratchDir,
		Kept:         opts.Keep,
		FilesChecked: spilled.summary.FileCount,
		FilesTotal:   spilled.summary.FileCount,
		BytesChecked: bytesVerified,
		Duration:     time.Since(start),
		Outcome:      outcome,
		FailedPaths:  nil,
		FailedCount:  failedCount,
		LeftOffCount: leftOffCount,
		Summary:      sealedAgentCheckSummary(outcome, spilled.summary.FileCount, failedCount),
		Restore:      restoreRes,
	}
	_ = root.Close()
	res.CleanupErr = cleanup()
	res.ReportErr = reportSealedUnlessLeftBehind(c, cfg, id, ts, manifestSHA256, manifestHashErr, openedStub, res)
	if res.ReportErr != nil {
		logf("could not send check report to server: %v", res.ReportErr)
	}
	return res, nil
}
