package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// maxCheckFailedPaths caps how many failed path strings Check retains in RAM
// for its report (matching the server's internal/backup.MaxFailedPaths = 200);
// FailedCount always records the exact total.
const maxCheckFailedPaths = 200

// checkUnsealedStream runs ebs-agent check on a normal (unsealed) backup in
// O(1) RAM by spilling the manifest, file list, and metadata inside
// opts.Scratch rather than materializing them in memory.
func checkUnsealedStream(c *client, restoreCfg, cfg Config, opts CheckOptions, id, ts string, manifest *chunkfmt.Manifest, ms *manifestFileSpill, start time.Time, log func(string)) (*CheckResult, error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}

	probeDir, err := scratchProbeDir(opts.Scratch)
	if err != nil {
		_ = ms.Close()
		return nil, fmt.Errorf("check scratch folder: %w", err)
	}
	var createdScratchDirs []string
	if opts.Scratch != "" {
		cur := filepath.Clean(opts.Scratch)
		for {
			_, serr := os.Stat(cur)
			if serr == nil {
				break
			}
			if !errors.Is(serr, fs.ErrNotExist) {
				break
			}
			createdScratchDirs = append(createdScratchDirs, cur)
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		if err := os.MkdirAll(opts.Scratch, 0o700); err != nil {
			_ = ms.Close()
			return nil, fmt.Errorf("create scratch folder %s: %w", opts.Scratch, err)
		}
	}
	keepScratchParent := false
	defer func() {
		if !keepScratchParent {
			for _, d := range createdScratchDirs {
				_ = os.Remove(d)
			}
		}
	}()

	spilled, err := spillAndValidateUnsealed(c, manifest, ms, "host", ts, prepareOptions{
		Datastore:  cfg.Datastore,
		BackupType: "host",
		BackupID:   id,
		BackupTime: ts,
		MasterKey:  cfg.MasterKey,
		KeepLinks:  runtime.GOOS != "windows",
	}, opts.Scratch, true)
	if err != nil {
		return nil, err
	}
	defer spilled.Close()

	manifestSHA256, manifestHashErr := fetchManifestSHA256Stream(c, cfg.Datastore, "host", id, ts, cfg.MasterKey, spilled.dir)

	// Pass 1: Size the backup from real validated indexes (never Manifest.TotalSize),
	// caching parsed entries up to maxCachedIndexEntries so post-restore
	// verification does not re-download them.
	indexFailedSorter, err := newPathKindSorter(spilled.dir)
	if err != nil {
		return nil, err
	}
	defer indexFailedSorter.Close()

	var (
		cachedIdx       = map[int64][]chunkfmt.DynamicEntry{}
		cachedCount     int
		realSize        int64
		indexFailedSeen bool
	)
	filesF, err := os.Open(spilled.filesPath)
	if err != nil {
		return nil, err
	}
	fbr := bufio.NewReaderSize(filesF, 64<<10)
	var fScratch []byte
	for i := int64(0); i < spilled.fileCount; i++ {
		fRec, rerr := readSpilledUnsealedFileRec(fbr, &fScratch)
		if rerr != nil {
			_ = filesF.Close()
			return nil, rerr
		}
		idxStream, idxErr := openValidatedIndexStream(c, cfg.Datastore, "host", id, ts, fRec.asRestoreFile(), spilled.dir)
		if idxErr != nil {
			logf("index check failed for %s: %v", fRec.rel, idxErr)
			if aerr := indexFailedSorter.Add(fRec.rel, 0); aerr != nil {
				_ = filesF.Close()
				return nil, aerr
			}
			indexFailedSeen = true
			continue
		}
		size, serr := idxStream.DataSize()
		if serr != nil {
			_ = idxStream.Close()
			logf("index size check failed for %s: %v", fRec.rel, serr)
			if aerr := indexFailedSorter.Add(fRec.rel, 0); aerr != nil {
				_ = filesF.Close()
				return nil, aerr
			}
			indexFailedSeen = true
			continue
		}
		realSize = addDryRunSize(realSize, size)
		if idxStream.IsInline() {
			entries := idxStream.InlineEntries()
			if cachedCount+len(entries) <= maxCachedIndexEntries {
				cachedIdx[fRec.idx] = entries
				cachedCount += len(entries)
			}
		}
		_ = idxStream.Close()
	}
	if err := expectEOF(fbr, "spilled unsealed file list"); err != nil {
		_ = filesF.Close()
		return nil, err
	}
	_ = filesF.Close()

	if indexFailedSeen {
		failedPaths, failedCount, ferr := collectUniqueFailedPaths(indexFailedSorter, maxCheckFailedPaths)
		if ferr != nil {
			return nil, ferr
		}
		res := &CheckResult{
			BackupID:     id,
			BackupTime:   ts,
			FilesChecked: spilled.fileCount,
			FilesTotal:   spilled.fileCount,
			Duration:     time.Since(start),
			Outcome:      DryRunFailed,
			FailedPaths:  failedPaths,
			FailedCount:  failedCount,
			Summary:      fmt.Sprintf("%d of %d file(s) had damaged or missing indexes", failedCount, spilled.fileCount),
		}
		_ = indexFailedSorter.Close()
		_ = spilled.Close()
		res.ReportErr = sendCheckReport(c, cfg, id, ts, manifestSHA256, manifestHashErr, res)
		if res.ReportErr != nil {
			logf("could not send check report to server: %v", res.ReportErr)
		}
		return res, nil
	}

	// Refuse before creating the scratch folder or writing anything if the
	// scratch filesystem has less free space than realSize + 10% + entry overhead.
	freeBytes, err := diskFreeBytes(probeDir)
	if err != nil {
		return nil, fmt.Errorf("check free space in %s: %w", probeDir, err)
	}
	entries := uint64(spilled.metaEntryCount)
	if n := uint64(spilled.fileCount); n > entries {
		entries = n
	}
	neededBytes := requiredScratchBytes(uint64(realSize))
	if overhead := entries * scratchBytesPerEntry; neededBytes > math.MaxUint64-overhead {
		neededBytes = math.MaxUint64
	} else {
		neededBytes += overhead
	}
	if freeBytes < neededBytes {
		return nil, fmt.Errorf("not enough free space in %s: need %s (%s backup plus 10%% headroom and room for %d files and folders), only %s available",
			probeDir, formatBytesPlain(neededBytes), formatBytesPlain(uint64(realSize)), entries, formatBytesPlain(freeBytes))
	}
	if freeInodes, known, ierr := diskFreeInodes(probeDir); ierr != nil {
		return nil, fmt.Errorf("check free inodes in %s: %w", probeDir, ierr)
	} else if needInodes := entries + entries/10 + 1; known && freeInodes < needInodes {
		return nil, fmt.Errorf("not enough free inodes in %s: the check restores %d files and folders and needs %d free, only %d available",
			probeDir, entries, needInodes, freeInodes)
	}

	keepScratchParent = true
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

	restoreRes, failedPath, rerr := executeSpilledUnsealedRestore(c, restoreCfg, id, ts, spilled, scratchDir, nil, log)
	if rerr != nil {
		var failedPaths []string
		if failedPath != "" {
			failedPaths = []string{failedPath}
		}
		var checkedFiles, bytesWritten, leftOff int64
		if restoreRes != nil {
			checkedFiles = int64(restoreRes.Files)
			bytesWritten = restoreRes.BytesWritten
			leftOff = int64(restoreRes.LeftOffTotal())
		}
		if len(failedPaths) > 0 && checkedFiles < spilled.fileCount {
			checkedFiles++
		}
		failedCount := int64(len(failedPaths))
		if failedCount == 0 {
			failedCount = 1
		}
		res := &CheckResult{
			BackupID:     id,
			BackupTime:   ts,
			ScratchDir:   scratchDir,
			Kept:         opts.Keep,
			FilesChecked: checkedFiles,
			FilesTotal:   spilled.fileCount,
			BytesChecked: bytesWritten,
			Duration:     time.Since(start),
			Outcome:      DryRunFailed,
			FailedPaths:  failedPaths,
			FailedCount:  failedCount,
			LeftOffCount: leftOff,
			Summary:      rerr.Error(),
			Restore:      restoreRes,
		}
		_ = indexFailedSorter.Close()
		_ = spilled.Close()
		res.CleanupErr = cleanup()
		res.ReportErr = reportUnlessLeftBehind(c, cfg, id, ts, manifestSHA256, manifestHashErr, res)
		if res.ReportErr != nil {
			logf("could not send check report to server: %v", res.ReportErr)
		}
		return res, nil
	}

	if runtime.GOOS != "windows" {
		grantOwnerRead(scratchDir)
	}
	root, err := os.OpenRoot(scratchDir)
	if err != nil {
		return nil, fmt.Errorf("open scratch folder for verification: %w", err)
	}

	failedSorter, err := newPathKindSorter(spilled.dir)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	defer failedSorter.Close()

	var bytesVerified int64
	filesF2, err := os.Open(spilled.filesPath)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	fbr2 := bufio.NewReaderSize(filesF2, 64<<10)
	for i := int64(0); i < spilled.fileCount; i++ {
		fRec, rerr := readSpilledUnsealedFileRec(fbr2, &fScratch)
		if rerr != nil {
			_ = filesF2.Close()
			_ = root.Close()
			return nil, rerr
		}
		var idxStream *validatedIndexStream
		if entries, ok := cachedIdx[fRec.idx]; ok {
			idxStream = &validatedIndexStream{inline: entries}
		} else {
			var idxErr error
			idxStream, idxErr = openValidatedIndexStream(c, cfg.Datastore, "host", id, ts, fRec.asRestoreFile(), spilled.dir)
			if idxErr != nil {
				if aerr := failedSorter.Add(fRec.rel, 0); aerr != nil {
					_ = filesF2.Close()
					_ = root.Close()
					return nil, aerr
				}
				logf("check failed for %s: %v", fRec.rel, idxErr)
				continue
			}
		}
		n, verr := verifyRestoredFileStream(root, fRec.rel, idxStream)
		_ = idxStream.Close()
		if verr != nil {
			if aerr := failedSorter.Add(fRec.rel, 0); aerr != nil {
				_ = filesF2.Close()
				_ = root.Close()
				return nil, aerr
			}
			logf("check failed for %s: %v", fRec.rel, verr)
			continue
		}
		bytesVerified += n
	}
	if err := expectEOF(fbr2, "spilled unsealed file list"); err != nil {
		_ = filesF2.Close()
		_ = root.Close()
		return nil, err
	}
	_ = filesF2.Close()

	if spilled.hasMeta {
		metaF, err := os.Open(spilled.metaPath)
		if err != nil {
			_ = root.Close()
			return nil, err
		}
		mbr := bufio.NewReaderSize(metaF, 64<<10)
		var mScratch []byte
		for i := int64(0); i < spilled.metaWrittenCount; i++ {
			e, rerr := readSpilledMetaSeq(mbr, &mScratch)
			if rerr != nil {
				_ = metaF.Close()
				_ = root.Close()
				return nil, rerr
			}
			if merr := verifyRestoredMetaType(root, e); merr != nil {
				if aerr := failedSorter.Add(e.Path, 0); aerr != nil {
					_ = metaF.Close()
					_ = root.Close()
					return nil, aerr
				}
				logf("metadata check failed for %s: %v", e.Path, merr)
			}
		}
		if err := expectEOF(mbr, "spilled unsealed metadata"); err != nil {
			_ = metaF.Close()
			_ = root.Close()
			return nil, err
		}
		_ = metaF.Close()
	}

	failedPaths, failedCount, err := collectUniqueFailedPaths(failedSorter, maxCheckFailedPaths)
	if err != nil {
		_ = root.Close()
		return nil, err
	}

	leftOffCount := int64(restoreRes.LeftOffTotal()) + spilled.metaProblemCount
	outcome := DryRunAllCameBack
	var summary string
	switch {
	case failedCount > 0:
		outcome = DryRunFailed
		summary = fmt.Sprintf("%d of %d file(s) failed recovery verification", failedCount, spilled.fileCount)
	case leftOffCount > 0:
		outcome = DryRunLeftOff
		summary = "all files restored and matched; some permissions or details were left off"
	default:
		summary = fmt.Sprintf("all %d file(s) restored and matched", spilled.fileCount)
	}

	res := &CheckResult{
		BackupID:     id,
		BackupTime:   ts,
		ScratchDir:   scratchDir,
		Kept:         opts.Keep,
		FilesChecked: spilled.fileCount,
		FilesTotal:   spilled.fileCount,
		BytesChecked: bytesVerified,
		Duration:     time.Since(start),
		Outcome:      outcome,
		FailedPaths:  failedPaths,
		FailedCount:  failedCount,
		LeftOffCount: leftOffCount,
		Summary:      summary,
		Restore:      restoreRes,
	}
	_ = root.Close()
	_ = failedSorter.Close()
	_ = indexFailedSorter.Close()
	_ = spilled.Close()
	res.CleanupErr = cleanup()
	res.ReportErr = reportUnlessLeftBehind(c, cfg, id, ts, manifestSHA256, manifestHashErr, res)
	if res.ReportErr != nil {
		logf("could not send check report to server: %v", res.ReportErr)
	}
	return res, nil
}

func collectUniqueFailedPaths(s *pathKindSorter, sampleCap int) ([]string, int64, error) {
	var (
		out      []string
		count    int64
		lastPath string
		haveLast bool
	)
	err := s.Merge(func(p string, _ byte, _ uint64) error {
		if haveLast && p == lastPath {
			return nil
		}
		lastPath = p
		haveLast = true
		count++
		if sampleCap <= 0 || len(out) < sampleCap {
			out = append(out, p)
		}
		return nil
	})
	return out, count, err
}

// fetchManifestSHA256Stream streams the snapshot's raw index.json bytes,
// computes their exact SHA-256, validates the JSON structure, and (when
// masterKey is supplied) verifies the HMAC-SHA256 signature in O(1) RAM by
// spilling the file list into spillDir.
func fetchManifestSHA256Stream(c *client, ds, typ, id, ts string, masterKey []byte, spillDir string) (string, error) {
	rc, err := c.GetFileStream(ds, typ, id, ts, "index.json")
	if err != nil {
		return "", fmt.Errorf("download raw index.json: %w", err)
	}
	defer rc.Close()

	h := sha256.New()
	tr := io.TeeReader(rc, h)

	var (
		rawSpill *manifestFileSpill
		rawF     *os.File
		rawBW    *bufio.Writer
		onFile   func(chunkfmt.ManifestFile) error
	)
	if len(masterKey) == 32 {
		dir, derr := os.MkdirTemp(spillDir, "ebs-raw-manifest-*")
		if derr != nil {
			return "", derr
		}
		rawSpill = &manifestFileSpill{dir: dir, path: filepath.Join(dir, "files.bin")}
		defer rawSpill.Close()
		rawF, derr = os.Create(rawSpill.path)
		if derr != nil {
			return "", derr
		}
		rawBW = bufio.NewWriterSize(rawF, 64<<10)
		onFile = func(mf chunkfmt.ManifestFile) error {
			if err := writeManifestFileRec(rawBW, mf); err != nil {
				return err
			}
			rawSpill.count++
			return nil
		}
	}

	m, err := decodeManifestStream(tr, "index.json", onFile)
	if rawF != nil {
		ferr := rawBW.Flush()
		cerr := rawF.Close()
		if err == nil {
			if ferr != nil {
				err = ferr
			} else {
				err = cerr
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("parse raw index.json: %w", err)
	}
	// Drain any trailing whitespace after the JSON object so h hashes every raw byte.
	if _, derr := io.Copy(io.Discard, tr); derr != nil {
		return "", fmt.Errorf("read raw index.json: %w", derr)
	}

	if len(masterKey) == 32 {
		filesNonNull := m.Files != nil || rawSpill.count > 0
		m.Files = nil
		var mk chunkfmt.MasterKey
		copy(mk[:], masterKey)
		if verr := chunkfmt.EnforceManifestSignatureStream(m, filesNonNull, rawSpill.Iter, mk.HMACKey(), true); verr != nil {
			return "", fmt.Errorf("raw index.json signature invalid: %w", verr)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
