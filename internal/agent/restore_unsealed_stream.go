package agent

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// unsealedWriteRestoredFile is writeRestoredFileFrom in production; swapped
// only by the 20M-file scale test to avoid 20M sequential APFS fsyncs while
// still driving the full streaming manifest/meta/sort/index/chunk pipeline.
var unsealedWriteRestoredFile = writeRestoredFileFrom

func restoreUnsealedStream(c *client, cfg Config, typ, id, ts string, manifest *chunkfmt.Manifest, ms *manifestFileSpill, dest string, log func(string)) (*RestoreResult, error) {
	spilled, err := spillAndValidateUnsealed(c, manifest, ms, typ, ts, prepareOptions{
		Datastore:  cfg.Datastore,
		BackupType: typ,
		BackupID:   id,
		BackupTime: ts,
		MasterKey:  cfg.MasterKey,
		KeepLinks:  runtime.GOOS != "windows",
	}, "", true)
	if err != nil {
		return nil, err
	}
	defer spilled.Close()
	res, _, err := executeSpilledUnsealedRestore(c, cfg, id, ts, spilled, dest, nil, log)
	return res, err
}

func executeSpilledUnsealedRestore(c *client, cfg Config, id, ts string, spilled *spilledUnsealedArchive, dest string, cachedIdx map[int64][]chunkfmt.DynamicEntry, log func(string)) (res *RestoreResult, failedPath string, err error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	hdr := spilled.hdr

	result := &RestoreResult{
		HasMetadata: spilled.hasMeta,
		Verified:    spilled.verified,
		BackupID:    id,
		BackupTime:  ts,
		stream:      &restoreStreamState{},
	}
	if spilled.leaderSet != nil {
		leadersMap, lerr := newDiskStatMap(spilled.dir)
		if lerr != nil {
			return nil, "", lerr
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

	pol := newMetaPolicy(cfg, spilled.verified, hdr)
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
	if spilled.hasMeta && !spilled.verified && runtime.GOOS != "windows" {
		how := "pass -keyfile with the datastore's recovery key"
		if !isRoot() {
			how += " and run the restore as root"
		}
		logf("the backup's permissions could not be verified (no -keyfile): %s are not restored; %s to restore them", privileged, how)
	}
	if spilled.hasMeta && spilled.verified && !isRoot() && !cfg.IgnoreOwnership && runtime.GOOS != "windows" {
		logf("not running as root: %s are not restored; run the restore as root to restore them", privileged)
	}
	if spilled.hasMeta && hdr.OS != "" && hdr.OS != runtime.GOOS && runtime.GOOS != "windows" {
		logf("this backup was made on %s: its access lists and extended attributes only mean something there, so they are not restored here", hdr.OS)
	}

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, "", err
	}
	defer root.Close()

	var metaF *os.File
	if spilled.hasMeta {
		metaF, err = os.Open(spilled.metaPath)
		if err != nil {
			return nil, "", err
		}
		defer metaF.Close()
	}

	beforeMap, anyWinReplaces, err := precheckPlanSorter(root, spilled.dir, spilled.planSorter, metaF, spilled.winSDFiles, pol, dest, cfg.Overwrite)
	_ = spilled.planSorter.Close()
	if err != nil {
		return nil, "", err
	}
	if beforeMap != nil {
		defer beforeMap.Close()
		result.stream.beforeHas = func(rel string) bool {
			_, _, ok, gerr := beforeMap.Get(rel)
			return gerr == nil && ok
		}
	}
	if anyWinReplaces {
		if err := probeWinListsOnce(root); err != nil {
			return nil, "", err
		}
	}
	if err := checkClashSorter(root, spilled.clashSorter); err != nil {
		return nil, "", err
	}
	_ = spilled.clashSorter.Close()
	if !cfg.Overwrite && spilled.fileCount > 0 {
		if err := canAddWithoutReplacing(root); err != nil {
			return nil, "", fmt.Errorf("refusing to restore: this file system cannot add a file without a chance of replacing one (%v); restore into an empty folder and pass -overwrite", err)
		}
	}

	// Step 1: Create missing folders parents-first.
	createdPath := filepath.Join(spilled.dir, "created_dirs.bin")
	createdF, err := os.Create(createdPath)
	if err != nil {
		return nil, "", err
	}
	defer createdF.Close()
	createdBW := bufio.NewWriterSize(createdF, 64<<10)

	createdDesc, err := newDepthDescPathSorter(spilled.dir)
	if err != nil {
		return nil, "", err
	}
	defer createdDesc.Close()

	existingDesc, err := newDepthDescPathSorter(spilled.dir)
	if err != nil {
		return nil, "", err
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

	var failedDir string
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
		if mOff != noMetaOffset && metaF != nil {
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
			failedDir = d
			return fmt.Errorf("create folder %s: %w", d, mkErr)
		}
		fi, lerr := root.Lstat(name)
		if lerr != nil || !fi.IsDir() {
			failedDir = d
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
		return result, failedDir, err
	}
	if err := createdBW.Flush(); err != nil {
		return result, "", err
	}
	_ = spilled.dirSorter.Close()

	fetch := func(dig string) ([]byte, error) {
		return fetchVerifiedChunk(c, cfg.Datastore, dig)
	}
	getIndexStream := func(idx int64, f restoreFile) (*validatedIndexStream, error) {
		if cachedIdx != nil {
			if entries, ok := cachedIdx[idx]; ok {
				return &validatedIndexStream{inline: entries}, nil
			}
		}
		return openValidatedIndexStream(c, cfg.Datastore, spilled.backupType, id, ts, f, spilled.dir)
	}

	var (
		defF          *os.File
		roleF         *os.File
		roleBR        *bufio.Reader
		leaderIdxHash *diskBytesMap
	)
	if spilled.deferredCount > 0 {
		defF, err = os.Open(spilled.deferredPath)
		if err != nil {
			return result, "", err
		}
		defer defF.Close()

		roleF, err = os.Open(spilled.fileRolePath)
		if err != nil {
			return result, "", err
		}
		defer roleF.Close()
		roleBR = bufio.NewReaderSize(roleF, 64<<10)

		leaderIdxHash, err = newDiskBytesMap(spilled.dir, 32)
		if err != nil {
			return result, "", err
		}
		defer leaderIdxHash.Close()

		result.stream.forEachFollower = func(lead string, fn func(other string) error) error {
			return forEachDeferredUnsealedFollower(defF, spilled.leaderGroupKV, lead, func(rec deferredUnsealedHardLinkRec) error {
				return fn(rec.rel)
			})
		}
		result.sameAsLeader = func(lead string, leadIdx []chunkfmt.DynamicEntry) (bool, error) {
			if leadIdx == nil {
				// Large streamed leader: write via a fresh temp file rather than in-place.
				return false, nil
			}
			same := true
			ferr := forEachDeferredUnsealedFollower(defF, spilled.leaderGroupKV, lead, func(rec deferredUnsealedHardLinkRec) error {
				idx, gerr := getValidatedIndex(c, cfg.Datastore, spilled.backupType, id, ts, restoreFile{name: rec.name, csum: rec.csum, rel: rec.rel})
				if gerr != nil {
					return gerr
				}
				if !sameChunks(idx, leadIdx) {
					same = false
					return errStopIter
				}
				return nil
			})
			if ferr != nil && !errors.Is(ferr, errStopIter) {
				return false, ferr
			}
			return same, nil
		}
	}

	// Step 2: Stream non-follower files in manifest order.
	filesF, err := os.Open(spilled.filesPath)
	if err != nil {
		return result, "", err
	}
	defer filesF.Close()
	fbr := bufio.NewReaderSize(filesF, 64<<10)

	metaOffF, err := os.Open(spilled.fileMetaOffPath)
	if err != nil {
		return result, "", err
	}
	defer metaOffF.Close()
	mOffBR := bufio.NewReaderSize(metaOffF, 64<<10)

	var fileScratch []byte
	var mOffBuf [8]byte
	for i := int64(0); i < spilled.fileCount; i++ {
		fRec, rerr := readSpilledUnsealedFileRec(fbr, &fileScratch)
		if rerr != nil {
			return result, "", rerr
		}
		if _, rerr := io.ReadFull(mOffBR, mOffBuf[:]); rerr != nil {
			return result, "", rerr
		}
		mOff := binary.LittleEndian.Uint64(mOffBuf[:])

		role := fileRoleNormal
		if roleBR != nil {
			role, rerr = roleBR.ReadByte()
			if rerr != nil {
				return result, "", rerr
			}
		}
		if role == fileRoleFollower {
			continue
		}

		var me *metaEntry
		if mOff != noMetaOffset && metaF != nil {
			e, merr := readSpilledMetaAt(metaF, mOff, &metaScratch)
			if merr != nil {
				return result, fRec.rel, merr
			}
			if e.Kind == kindFile {
				me = &e
			}
		}
		before, berr := lookupBefore(beforeMap, root, fRec.rel)
		if berr != nil {
			return result, fRec.rel, fmt.Errorf("%s: %w", fRec.rel, berr)
		}
		idxStream, gerr := getIndexStream(fRec.idx, fRec.asRestoreFile())
		if gerr != nil {
			return result, fRec.rel, gerr
		}
		var (
			n    int64
			werr error
		)
		if idxStream.IsInline() {
			n, werr = unsealedWriteRestoredFile(root, fRec.rel, before, idxStream.InlineEntries(), fetch, me, pol, cfg.Overwrite, result)
		} else {
			n, werr = writeRestoredFileStream(root, fRec.rel, before, nil, func(w io.Writer) (int64, error) {
				return writeChunksStream(w, idxStream, fetch)
			}, me, pol, cfg.Overwrite, result)
		}
		if werr != nil {
			_ = idxStream.Close()
			return result, fRec.rel, fmt.Errorf("%s: %w", fRec.rel, werr)
		}
		if role == fileRoleLeader {
			sum, herr := idxStream.EntryHash()
			if herr != nil {
				_ = idxStream.Close()
				return result, fRec.rel, herr
			}
			if perr := leaderIdxHash.Put(fRec.rel, sum[:]); perr != nil {
				_ = idxStream.Close()
				return result, fRec.rel, perr
			}
		}
		_ = idxStream.Close()
		result.BytesWritten += n
		result.Files++
		logf("restored %s", fRec.rel)
	}
	if err := expectEOF(fbr, "spilled unsealed file list"); err != nil {
		return result, "", err
	}

	// Step 2b: Restore deferred hard-link followers.
	if spilled.deferredCount > 0 {
		if result.stream.leaders != nil {
			if ferr := result.stream.leaders.Freeze(); ferr != nil {
				return result, "", ferr
			}
		}
		if ferr := leaderIdxHash.Freeze(); ferr != nil {
			return result, "", ferr
		}
		dbr := bufio.NewReaderSize(defF, 64<<10)
		var defScratch []byte
		for i := int64(0); i < spilled.deferredCount; i++ {
			df, rerr := readDeferredUnsealedHardLinkRec(dbr, &defScratch)
			if rerr != nil {
				return result, "", rerr
			}
			before, berr := lookupBefore(beforeMap, root, df.rel)
			if berr != nil {
				return result, df.rel, fmt.Errorf("%s: %w", df.rel, berr)
			}
			idxStream, gerr := openValidatedIndexStream(c, cfg.Datastore, spilled.backupType, id, ts, restoreFile{name: df.name, csum: df.csum, rel: df.rel}, spilled.dir)
			if gerr != nil {
				return result, df.rel, gerr
			}
			leadHash, haveLead, lerr := leaderIdxHash.Get(df.lead)
			if lerr != nil {
				_ = idxStream.Close()
				return result, df.rel, lerr
			}
			ownHash, herr := idxStream.EntryHash()
			if herr != nil {
				_ = idxStream.Close()
				return result, df.rel, herr
			}
			same := haveLead && bytes.Equal(ownHash[:], leadHash)

			var ownMe, leadMe *metaEntry
			if !same && df.metaOff != noMetaOffset && metaF != nil {
				e, merr := readSpilledMetaAt(metaF, df.metaOff, &metaScratch)
				if merr != nil {
					_ = idxStream.Close()
					return result, df.rel, merr
				}
				if e.Kind == kindFile {
					ownMe = &e
				}
			}
			if same && df.leadMetaOff != noMetaOffset && metaF != nil {
				e, merr := readSpilledMetaAt(metaF, df.leadMetaOff, &metaScratch)
				if merr != nil {
					_ = idxStream.Close()
					return result, df.rel, merr
				}
				if e.Kind == kindFile {
					leadMe = &e
				}
			}

			result.stream.isFollow = true
			n, linked, ferr := restoreFollowerStream(root, df.rel, df.lead, before, same, func(w io.Writer) (int64, error) {
				return writeChunksStream(w, idxStream, fetch)
			}, ownMe, leadMe, pol, cfg.Overwrite, result)
			result.stream.isFollow = false
			_ = idxStream.Close()
			if ferr != nil {
				return result, df.rel, fmt.Errorf("%s: %w", df.rel, ferr)
			}
			result.BytesWritten += n
			result.Files++
			if linked {
				result.HardLinks++
				logf("restored %s (a hard link to %s)", df.rel, df.lead)
			} else {
				logf("restored %s", df.rel)
			}
		}
		if err := expectEOF(dbr, "spilled deferred hard links"); err != nil {
			return result, "", err
		}
	}

	// Step 3: Restore symbolic links (on Unix).
	if runtime.GOOS != "windows" && spilled.linksCount > 0 {
		linksF, err := os.Open(spilled.linksPath)
		if err != nil {
			return result, "", err
		}
		defer linksF.Close()
		lbr := bufio.NewReaderSize(linksF, 64<<10)
		var lScratch []byte
		for i := int64(0); i < spilled.linksCount; i++ {
			e, rerr := readSpilledMetaSeq(lbr, &lScratch)
			if rerr != nil {
				return result, "", fmt.Errorf("read spilled link %d of %d: %w", i+1, spilled.linksCount, rerr)
			}
			before, berr := lookupBefore(beforeMap, root, e.Path)
			if berr != nil {
				return result, e.Path, fmt.Errorf("%s: %w", e.Path, berr)
			}
			if err := restoreLink(root, e, before, pol, cfg.Overwrite, result); err != nil {
				return result, e.Path, fmt.Errorf("%s: %w", e.Path, err)
			}
			result.Links++
		}
		if err := expectEOF(lbr, "spilled links"); err != nil {
			return result, "", err
		}
	}

	// Step 4: Finish created folders deepest-first, then restore mtimes of pre-existing folders.
	finishedFolders = true
	if createdCount > 0 {
		if err := finishStreamFolders(root, createdF, createdDesc, metaF, pol, result); err != nil {
			return result, "", err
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
		return result, "", err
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
	return result, "", nil
}
