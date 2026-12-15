package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func restoreSealedStreamFull(c *client, cfg Config, typ, id, ts string, layout *sealedStreamLayout, dest string, log func(string)) (*RestoreResult, error) {
	spilled, err := spillAndValidateFormat4(c, cfg, typ, id, ts, layout, "")
	if err != nil {
		return nil, err
	}
	defer spilled.Close()
	res, _, err := executeSpilledFormat4Restore(c, cfg, id, ts, spilled, dest, nil, log)
	return res, err
}

func executeSpilledFormat4Restore(c *client, cfg Config, id, ts string, spilled *spilledFormat4Archive, dest string, linkedRec *linkedFollowerRecorder, log func(string)) (res *RestoreResult, isDataErr bool, err error) {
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
		HasMetadata: true,
		Verified:    true,
		BackupID:    id,
		BackupTime:  ts,
		stream:      &restoreStreamState{},
	}
	if spilled.leaderSet != nil {
		leadersMap, lerr := newDiskStatMap(spilled.dir)
		if lerr != nil {
			return nil, false, lerr
		}
		defer leadersMap.Close()
		result.stream.leaders = leadersMap
		result.stream.isLeader = func(rel string) bool {
			ok, gerr := spilled.leaderSet.Contains(rel)
			return gerr == nil && ok
		}
	}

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
		if err != nil {
			res = result
		}
	}()

	pol := newMetaPolicy(cfg, true, hdr)
	if pol.winSD {
		if perr := winEnableRestorePrivilege(); perr != nil {
			pol = winNoRestoreRight(pol, perr)
		}
	}
	winRestoreNotesCounts(spilled.winSDFiles, spilled.winSDFolders, pol, logf)
	privileged := "owners and setuid and setgid bits"
	if runtime.GOOS == "linux" && hdr.OS == "linux" {
		privileged = "owners, setuid and setgid bits, access lists and file capabilities"
	}
	if runtime.GOOS == "darwin" && hdr.OS == "darwin" {
		privileged = "owners, setuid and setgid bits and access lists"
	}
	if !isRoot() && !cfg.IgnoreOwnership && runtime.GOOS != "windows" {
		logf("not running as root: %s are not restored; run the restore as root to restore them", privileged)
	}
	if hdr.OS != "" && hdr.OS != runtime.GOOS && runtime.GOOS != "windows" {
		logf("this backup was made on %s: its access lists and extended attributes only mean something there, so they are not restored here", hdr.OS)
	}

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return nil, false, err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()

	metaF, err := os.Open(spilled.metaPath)
	if err != nil {
		return nil, false, err
	}
	defer metaF.Close()

	// Pre-flight checks before creating any folder or writing any file in dest.
	beforeMap, anyWinReplaces, err := precheckStream(root, spilled, metaF, pol, dest, cfg.Overwrite)
	if err != nil {
		return nil, false, err
	}
	if beforeMap != nil {
		defer beforeMap.Close()
	}
	if anyWinReplaces {
		if err := probeWinListsOnce(root); err != nil {
			return nil, false, err
		}
	}
	if err := checkCollisionsStream(root, spilled); err != nil {
		return nil, false, err
	}
	if !cfg.Overwrite && spilled.summary.FileCount > 0 {
		if err := canAddWithoutReplacing(root); err != nil {
			return nil, false, fmt.Errorf("refusing to restore: this file system cannot add a file without a chance of replacing one (%v); restore into an empty folder and pass -overwrite", err)
		}
	}

	// Step 1: Create missing folders parents-first; private (0700 / owner-only)
	// when the backup kept their permissions, finished deepest-first even if
	// the restore stops part-way.
	createdPath := filepath.Join(spilled.dir, "created_dirs.bin")
	createdF, err := os.Create(createdPath)
	if err != nil {
		return nil, false, err
	}
	defer createdF.Close()
	createdBW := bufio.NewWriterSize(createdF, 64<<10)

	createdDesc, err := newDepthDescPathSorter(spilled.dir)
	if err != nil {
		return nil, false, err
	}
	defer createdDesc.Close()

	existingDesc, err := newDepthDescPathSorter(spilled.dir)
	if err != nil {
		return nil, false, err
	}
	defer existingDesc.Close()

	var (
		createdCount int
		createdOff   uint64
		metaScratch  []byte
		lastDir      string
	)
	finishedFolders := false
	defer func() {
		if !finishedFolders && createdCount > 0 {
			_ = createdBW.Flush()
			if ferr := finishStreamFolders(root, createdF, createdDesc, metaF, pol, result); ferr != nil {
				logf("could not give every folder its permissions after the restore stopped (they stay private): %v", ferr)
			}
		}
	}()

	if err := spilled.dirSorter.Merge(func(d string, _ byte, mOff uint64) error {
		if d == lastDir {
			return nil
		}
		lastDir = d
		var (
			hasMeta    bool
			e          metaEntry
			dirKept    bool
			winPrivate bool
		)
		if mOff != noMetaOffset {
			var rerr error
			e, rerr = readSpilledMetaAt(metaF, mOff, &metaScratch)
			if rerr != nil {
				return rerr
			}
			hasMeta = e.Kind == kindDir
			if hasMeta {
				dirKept = (pol.perms && e.Mode != nil) || winKept(&e, pol)
				winPrivate = winReplaces(&e, pol)
			}
		}

		name := filepath.FromSlash(d)
		var mkErr error
		var winID fileID
		switch {
		case !dirKept:
			mkErr = root.Mkdir(name, 0o755)
		case runtime.GOOS == "windows":
			if winPrivate {
				result.winPrivate = map[string]bool{d: true}
			} else {
				result.winPrivate = nil
			}
			result.winFolders = map[string]fileID{}
			mkErr = makeWinFolder(root, d, result)
			if mkErr == nil {
				winID = result.winFolders[d]
			}
			result.winPrivate = nil
			result.winFolders = nil
		default:
			mkErr = root.Mkdir(name, 0o700)
		}
		if mkErr == nil {
			recOff := createdOff
			n, werr := writeCreatedDirRec(createdBW, d, mOff, winID)
			if werr != nil {
				return werr
			}
			createdOff += uint64(n)
			if err := createdDesc.AddVal(d, 0, recOff); err != nil {
				return err
			}
			createdCount++
			return nil
		}
		if !errors.Is(mkErr, fs.ErrExist) {
			return fmt.Errorf("create folder %s: %w", d, mkErr)
		}
		fi, lerr := root.Lstat(name)
		if lerr != nil || !fi.IsDir() {
			return fmt.Errorf("%s changed while the restore ran", d)
		}
		if beforeMap != nil {
			rec, _, ok, gerr := beforeMap.Get(d)
			if gerr != nil {
				return gerr
			}
			if ok && rec.modeType.IsDir() {
				if err := existingDesc.AddVal(d, 0, 0); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return result, false, err
	}
	if err := createdBW.Flush(); err != nil {
		return result, false, err
	}

	// Step 2: Stream files in piece-stream order, sharing writeRestoredFileFrom.
	cache := newSealedPieceCache(c, cfg.Datastore, spilled.layout.key, sealedPieceCacheCap)

	filesF, err := os.Open(spilled.filesPath)
	if err != nil {
		return result, false, err
	}
	defer filesF.Close()
	fbr := bufio.NewReaderSize(filesF, 64<<10)

	metaOffF, err := os.Open(spilled.fileMetaOffPath)
	if err != nil {
		return result, false, err
	}
	defer metaOffF.Close()
	mOffBR := bufio.NewReaderSize(metaOffF, 64<<10)

	var roleF *os.File
	var roleBR *bufio.Reader
	if spilled.deferredCount > 0 {
		roleF, err = os.Open(spilled.fileRolePath)
		if err != nil {
			return result, false, err
		}
		defer roleF.Close()
		roleBR = bufio.NewReaderSize(roleF, 64<<10)
	}

	var fileScratch []byte
	var mOffBuf [8]byte
	for i := int64(0); i < spilled.summary.FileCount; i++ {
		fRec, rerr := readSpilledFileRec(fbr, &fileScratch)
		if rerr != nil {
			return result, false, rerr
		}
		if _, rerr := io.ReadFull(mOffBR, mOffBuf[:]); rerr != nil {
			return result, false, rerr
		}
		mOff := binary.LittleEndian.Uint64(mOffBuf[:])

		role := fileRoleNormal
		if roleBR != nil {
			role, rerr = roleBR.ReadByte()
			if rerr != nil {
				return result, false, rerr
			}
		}
		if role == fileRoleFollower {
			continue
		}

		wantSum := hex.EncodeToString(fRec.wantSum[:])
		var me *metaEntry
		if mOff != noMetaOffset {
			e, merr := readSpilledMetaAt(metaF, mOff, &metaScratch)
			if merr != nil {
				return result, false, merr
			}
			if e.Kind == kindFile {
				me = &e
			}
		}
		before, berr := lookupBefore(beforeMap, root, fRec.rel)
		if berr != nil {
			return result, false, fmt.Errorf("%s: %w", fRec.rel, berr)
		}

		n, werr := writeStreamFileViaRestore(root, fRec.rel, before, fRec.size, fRec.startOff, wantSum, spilled.pieceDisk, cache, me, pol, cfg.Overwrite, result)
		if werr != nil {
			return result, isSealedDataErr(werr), fmt.Errorf("%s: %w", fRec.rel, werr)
		}
		result.BytesWritten += n
		result.Files++
		logf("restored %s", fRec.rel)
	}
	if err := expectEOF(fbr, "spilled file list"); err != nil {
		return result, false, err
	}

	// Step 2b: Restore hard-link followers via linkToLeader / writeRestoredFileStream.
	if spilled.deferredCount > 0 {
		if result.stream.leaders != nil {
			if ferr := result.stream.leaders.Freeze(); ferr != nil {
				return result, false, ferr
			}
		}
		defF, err := os.Open(spilled.deferredPath)
		if err != nil {
			return result, false, err
		}
		defer defF.Close()
		dbr := bufio.NewReaderSize(defF, 64<<10)
		var defScratch []byte
		for i := int64(0); i < spilled.deferredCount; i++ {
			df, rerr := readDeferredHardLinkRec(dbr, &defScratch)
			if rerr != nil {
				return result, false, rerr
			}
			before, berr := lookupBefore(beforeMap, root, df.rel)
			if berr != nil {
				return result, false, fmt.Errorf("%s: %w", df.rel, berr)
			}
			if df.leadSize == df.size && df.leadWantSum == df.wantSum {
				lerr := linkToLeader(root, df.rel, df.lead, before, cfg.Overwrite, result)
				if lerr == nil {
					result.HardLinks++
					result.Files++
					if linkedRec != nil {
						if err := linkedRec.Add(linkedFollowerCheckRec{
							rel:      df.rel,
							startOff: df.startOff,
							size:     df.size,
							wantSum:  df.wantSum,
						}); err != nil {
							return result, false, err
						}
					}
					logf("restored %s (a hard link to %s)", df.rel, df.lead)
					continue
				}
				if errors.Is(lerr, errNoHardLink) {
					result.Unlinked++
					result.leftOff(LeftHardLinks, df.rel)
					var leadMe *metaEntry
					if df.leadMetaOff != noMetaOffset {
						e, merr := readSpilledMetaAt(metaF, df.leadMetaOff, &metaScratch)
						if merr != nil {
							return result, false, merr
						}
						if e.Kind == kindFile {
							e.Path = df.rel
							leadMe = &e
						}
					}
					result.stream.isFollow = true
					n, werr := writeStreamFileViaRestore(root, df.rel, before, df.size, df.startOff, df.wantSum, spilled.pieceDisk, cache, leadMe, pol, cfg.Overwrite, result)
					result.stream.isFollow = false
					if werr != nil {
						return result, isSealedDataErr(werr), fmt.Errorf("%s: %w", df.rel, werr)
					}
					result.BytesWritten += n
					result.Files++
					logf("restored %s", df.rel)
					continue
				}
				return result, false, fmt.Errorf("%s: %w", df.rel, lerr)
			}

			// Contents differ from leader: restore as separate file with own metadata.
			var ownMe *metaEntry
			if df.metaOff != noMetaOffset {
				e, merr := readSpilledMetaAt(metaF, df.metaOff, &metaScratch)
				if merr != nil {
					return result, false, merr
				}
				if e.Kind == kindFile {
					ownMe = &e
				}
			}
			result.stream.isFollow = true
			n, werr := writeStreamFileViaRestore(root, df.rel, before, df.size, df.startOff, df.wantSum, spilled.pieceDisk, cache, ownMe, pol, cfg.Overwrite, result)
			result.stream.isFollow = false
			if werr != nil {
				return result, isSealedDataErr(werr), fmt.Errorf("%s: %w", df.rel, werr)
			}
			result.BytesWritten += n
			result.Files++
			logf("restored %s", df.rel)
		}
		if err := expectEOF(dbr, "spilled deferred hard links"); err != nil {
			return result, false, err
		}
	}

	// Step 3: Restore symbolic links (on Unix) via restoreLink.
	if runtime.GOOS != "windows" {
		linksF, err := os.Open(spilled.linksPath)
		if err != nil {
			return result, false, err
		}
		defer linksF.Close()
		lbr := bufio.NewReaderSize(linksF, 64<<10)
		var lScratch []byte
		for i := int64(0); i < spilled.linksCount; i++ {
			e, rerr := readSpilledMetaSeq(lbr, &lScratch)
			if rerr != nil {
				return result, false, fmt.Errorf("read spilled link %d of %d: %w", i+1, spilled.linksCount, rerr)
			}
			before, berr := lookupBefore(beforeMap, root, e.Path)
			if berr != nil {
				return result, false, fmt.Errorf("%s: %w", e.Path, berr)
			}
			if err := restoreLink(root, e, before, pol, cfg.Overwrite, result); err != nil {
				return result, false, fmt.Errorf("%s: %w", e.Path, err)
			}
			result.Links++
		}
		if err := expectEOF(lbr, "spilled links"); err != nil {
			return result, false, err
		}
	}

	// Step 4: Finish created folders deepest-first (permissions, ACLs, xattrs,
	// Windows SD/FA/CT, times), then restore mtimes of pre-existing folders.
	finishedFolders = true
	if createdCount > 0 {
		if err := finishStreamFolders(root, createdF, createdDesc, metaF, pol, result); err != nil {
			return result, false, err
		}
	}
	var (
		timeless      []string
		timelessCount int
	)
	if err := existingDesc.Merge(func(d string, _ byte, _ uint64) error {
		if beforeMap == nil {
			return nil
		}
		name := filepath.FromSlash(d)
		now, lerr := root.Lstat(name)
		if lerr != nil {
			timelessCount++
			if len(timeless) < MaxLeftOffPaths {
				timeless = append(timeless, d)
			}
			return nil
		}
		if !now.IsDir() {
			return nil
		}
		rec, fi, ok, gerr := beforeMap.Get(d)
		if gerr != nil {
			return gerr
		}
		if !ok {
			return nil
		}
		var origMTime time.Time
		if fi != nil {
			if !os.SameFile(fi, now) {
				return nil
			}
			origMTime = fi.ModTime()
		} else {
			if !rec.hasID {
				return nil
			}
			curID, okID := statFileID(root, name, now)
			if !okID || curID != rec.id {
				return nil
			}
			origMTime = rec.modTime()
		}
		if cerr := root.Chtimes(name, time.Time{}, origMTime); cerr != nil {
			timelessCount++
			if len(timeless) < MaxLeftOffPaths {
				timeless = append(timeless, d)
			}
		}
		return nil
	}); err != nil {
		return result, false, err
	}
	if timelessCount > 0 {
		logf("could not put back the modification time of %d folder(s) that were already there (they belong to another user, or could not be read): %s", timelessCount, strings.Join(timeless, ", "))
	}

	result.Folders = createdCount
	result.SkippedLinks = spilled.skippedLinks
	for _, p := range spilled.skippedLinkPaths {
		result.leftOff(LeftSymlinks, p)
	}
	for i := len(spilled.skippedLinkPaths); i < spilled.skippedLinks; i++ {
		result.leftOff(LeftSymlinks, "")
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
	return result, false, nil
}

func precheckStream(root *os.Root, spilled *spilledFormat4Archive, metaF *os.File, pol metaPolicy, dest string, overwrite bool) (*diskStatMap, bool, error) {
	return precheckPlanSorter(root, spilled.dir, spilled.planSorter, metaF, spilled.winSDFiles, pol, dest, overwrite)
}

func precheckPlanSorter(root *os.Root, spillDir string, planSorter *pathKindSorter, metaF *os.File, winSDFiles int, pol metaPolicy, dest string, overwrite bool) (*diskStatMap, bool, error) {
	var (
		beforeMap      *diskStatMap
		existingCount  int
		firstExisting  []string
		lastPath       string
		anyWinReplaces = pol.winSD && pol.winAttrs && winSDFiles > 0
		metaScratch    []byte
	)
	err := planSorter.Merge(func(p string, kind byte, metaOff uint64) error {
		if p == lastPath {
			return nil
		}
		lastPath = p
		name := filepath.FromSlash(p)
		fi, lerr := root.Lstat(name)
		if errors.Is(lerr, fs.ErrNotExist) {
			if !anyWinReplaces && kind == pathKindDir && pol.winSD && pol.winAttrs && metaOff != noMetaOffset && metaF != nil {
				if e, merr := readSpilledMetaAt(metaF, metaOff, &metaScratch); merr == nil && winReplaces(&e, pol) {
					anyWinReplaces = true
				}
			}
			return nil
		}
		if lerr != nil {
			return fmt.Errorf("refusing to restore %s: %w", p, lerr)
		}
		if beforeMap == nil {
			var merr error
			beforeMap, merr = newDiskStatMap(spillDir)
			if merr != nil {
				return merr
			}
		}
		if perr := beforeMap.Put(p, root, name, fi); perr != nil {
			return perr
		}
		switch {
		case kind == pathKindDir && fi.IsDir():
		case kind == pathKindDir:
			return fmt.Errorf("refusing to restore: %s in %s is a file or link, and the backup has a folder there", p, dest)
		case fi.IsDir():
			return fmt.Errorf("refusing to restore: %s in %s is a folder, and the backup has a %s there", p, dest, pathKindLabel(kind))
		default:
			existingCount++
			if len(firstExisting) < 3 {
				firstExisting = append(firstExisting, p)
			}
		}
		return nil
	})
	if err != nil {
		if beforeMap != nil {
			_ = beforeMap.Close()
		}
		return nil, false, err
	}
	if existingCount > 0 && !overwrite {
		if beforeMap != nil {
			_ = beforeMap.Close()
		}
		return nil, false, fmt.Errorf("refusing to restore: %d item(s) already exist in %s (%s); restore into an empty folder, or pass -overwrite to replace them",
			existingCount, dest, strings.Join(firstExisting, ", "))
	}
	if beforeMap != nil {
		if ferr := beforeMap.Freeze(); ferr != nil {
			_ = beforeMap.Close()
			return nil, false, ferr
		}
	}
	return beforeMap, anyWinReplaces, nil
}

func checkCollisionsStream(root *os.Root, spilled *spilledFormat4Archive) error {
	return checkClashSorter(root, spilled.clashSorter)
}

func checkClashSorter(root *os.Root, clashSorter *strPairSorter) error {
	probed := map[string]bool{}
	var prevKey, prevFull string
	havePrev := false
	return clashSorter.Merge(func(key, full string, _ uint64) error {
		if havePrev && key == prevKey {
			if full == prevFull {
				return nil
			}
			dir := key[:strings.IndexByte(key, 0)]
			folds, ok := probed[dir]
			if !ok {
				if len(probed) >= 4096 {
					probed = map[string]bool{}
				}
				folds = folderFoldsCase(root, dir)
				probed[dir] = folds
			}
			if !folds && (!isASCII(prevFull) || !isASCII(full)) {
				folds = folderFoldsPair(root, dir, path.Base(prevFull), path.Base(full))
			}
			if folds {
				return fmt.Errorf("refusing to restore: %q and %q are the same name in that folder on this file system; restore onto one that tells them apart", prevFull, full)
			}
			return nil
		}
		prevKey = key
		prevFull = full
		havePrev = true
		return nil
	})
}

func lookupBefore(beforeMap *diskStatMap, root *os.Root, rel string) (os.FileInfo, error) {
	if beforeMap == nil {
		return nil, nil
	}
	rec, fi, ok, err := beforeMap.Get(rel)
	if err != nil || !ok {
		return nil, err
	}
	if fi != nil {
		return fi, nil
	}
	name := filepath.FromSlash(rel)
	cur, lerr := root.Lstat(name)
	if lerr != nil || !rec.matches(root, name, cur) {
		return nil, fmt.Errorf("it changed while the restore ran, and was left as it is")
	}
	return cur, nil
}

func writeCreatedDirRec(w io.Writer, d string, metaOff uint64, winID fileID) (int, error) {
	var hdr [28]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(d)))
	binary.LittleEndian.PutUint64(hdr[4:12], metaOff)
	binary.LittleEndian.PutUint64(hdr[12:20], winID.dev)
	binary.LittleEndian.PutUint64(hdr[20:28], winID.ino)
	if _, err := w.Write(hdr[:]); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, d); err != nil {
		return 0, err
	}
	return 28 + len(d), nil
}

func readCreatedDirRecAt(f *os.File, off uint64, scratch *[]byte) (string, uint64, fileID, error) {
	var hdr [28]byte
	if _, err := f.ReadAt(hdr[:], int64(off)); err != nil {
		return "", noMetaOffset, fileID{}, err
	}
	nU := binary.LittleEndian.Uint32(hdr[0:4])
	if nU > uint32(maxSealedPathBytes) {
		return "", noMetaOffset, fileID{}, fmt.Errorf("created dir path length %d exceeds limit", nU)
	}
	n := int(nU)
	if cap(*scratch) < n {
		*scratch = make([]byte, n)
	}
	buf := (*scratch)[:n]
	if _, err := f.ReadAt(buf, int64(off)+28); err != nil {
		return "", noMetaOffset, fileID{}, err
	}
	return string(buf),
		binary.LittleEndian.Uint64(hdr[4:12]),
		fileID{
			dev: binary.LittleEndian.Uint64(hdr[12:20]),
			ino: binary.LittleEndian.Uint64(hdr[20:28]),
		}, nil
}

func finishStreamFolders(root *os.Root, createdF *os.File, createdDesc *pathKindSorter, metaF *os.File, pol metaPolicy, res *RestoreResult) error {
	var (
		firstErr    error
		dirScratch  []byte
		metaScratch []byte
	)
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	merr := createdDesc.Merge(func(_ string, _ byte, recOff uint64) error {
		d, mOff, winID, rerr := readCreatedDirRecAt(createdF, recOff, &dirScratch)
		if rerr != nil {
			return rerr
		}
		var e metaEntry
		has := false
		if mOff != noMetaOffset {
			var merr error
			e, merr = readSpilledMetaAt(metaF, mOff, &metaScratch)
			if merr != nil {
				return merr
			}
			has = e.Kind == kindDir
		}
		if has {
			res.countWinWithheld(&e, pol)
			if winKept(&e, pol) {
				res.winFolders = map[string]fileID{d: winID}
				keep(wrap(d, finishWinFolder(root, d, e, pol, res)))
				res.winFolders = nil
				return nil
			}
		}
		f, err := root.Open(filepath.FromSlash(d))
		if err != nil {
			keep(fmt.Errorf("%s: %w", d, err))
			return nil
		}
		if fi, serr := f.Stat(); serr != nil || !fi.IsDir() {
			f.Close()
			keep(fmt.Errorf("%s changed while the restore ran", d))
			return nil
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
		return nil
	})
	if merr != nil && firstErr == nil {
		firstErr = merr
	}
	return firstErr
}

// streamSealedFileBody streams [startOff, startOff+size) from pieceDisk and
// cache into w in O(1) RAM while verifying exact byte count and SHA-256.
func streamSealedFileBody(w io.Writer, startOff, size int64, wantSum string, pieceDisk *sealedPieceIndexDisk, cache *sealedPieceCache) (int64, error) {
	if size == 0 {
		if wantSum != emptyFileSHA256 {
			return 0, sealedDataError{errors.New("empty file SHA-256 mismatch")}
		}
		return 0, nil
	}
	h := sha256.New()
	var written int64
	if err := pieceDisk.ForEachInRange(startOff, size, func(sl streamPieceSlice) error {
		plain, gerr := cache.get(sl.PieceID, sl.PieceSize)
		if gerr != nil {
			return gerr
		}
		if sl.From < 0 || sl.To < sl.From || sl.To > int64(len(plain)) {
			return sealedDataError{fmt.Errorf("sealed piece range [%d:%d] out of bounds for length %d", sl.From, sl.To, len(plain))}
		}
		chunk := plain[sl.From:sl.To]
		h.Write(chunk)
		n, werr := w.Write(chunk)
		written += int64(n)
		return werr
	}); err != nil {
		return written, err
	}
	if written != size || hex.EncodeToString(h.Sum(nil)) != wantSum {
		return written, sealedDataError{errors.New("restored file contents do not match archive SHA-256")}
	}
	return written, nil
}

func writeStreamFileViaRestore(root *os.Root, rel string, before os.FileInfo, size, startOff int64, wantSum string, pieceDisk *sealedPieceIndexDisk, cache *sealedPieceCache, me *metaEntry, pol metaPolicy, overwrite bool, res *RestoreResult) (int64, error) {
	if size == 0 && wantSum != emptyFileSHA256 {
		return 0, sealedDataError{errors.New("empty file SHA-256 mismatch")}
	}
	return writeRestoredFileStream(root, rel, before, nil, func(w io.Writer) (int64, error) {
		return streamSealedFileBody(w, startOff, size, wantSum, pieceDisk, cache)
	}, me, pol, overwrite, res)
}
