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
	"path/filepath"
	"runtime"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type linkedFollowerCheckRec struct {
	rel      string
	startOff int64
	size     int64
	wantSum  string
}

type linkedFollowerRecorder struct {
	f     *os.File
	bw    *bufio.Writer
	count int64
}

func newLinkedFollowerRecorder(path string) (*linkedFollowerRecorder, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &linkedFollowerRecorder{f: f, bw: bufio.NewWriterSize(f, 64<<10)}, nil
}

func (r *linkedFollowerRecorder) Add(rec linkedFollowerCheckRec) error {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(rec.rel)))
	if _, err := r.bw.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(r.bw, rec.rel); err != nil {
		return err
	}
	ws, err := hex.DecodeString(rec.wantSum)
	if err != nil || len(ws) != 32 {
		return fmt.Errorf("invalid sha256 %q", rec.wantSum)
	}
	var tail [48]byte
	binary.LittleEndian.PutUint64(tail[0:8], uint64(rec.startOff))
	binary.LittleEndian.PutUint64(tail[8:16], uint64(rec.size))
	copy(tail[16:48], ws)
	if _, err := r.bw.Write(tail[:]); err != nil {
		return err
	}
	r.count++
	return nil
}

func (r *linkedFollowerRecorder) Close() error {
	if r == nil || r.f == nil {
		return nil
	}
	ferr := r.bw.Flush()
	cerr := r.f.Close()
	r.f = nil
	if ferr != nil {
		return ferr
	}
	return cerr
}

func readLinkedFollowerCheckRec(br *bufio.Reader, scratch *[]byte) (linkedFollowerCheckRec, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return linkedFollowerCheckRec{}, err
	}
	nU := binary.LittleEndian.Uint32(hdr[:])
	if nU > uint32(maxSealedPathBytes) {
		return linkedFollowerCheckRec{}, fmt.Errorf("linked follower path length %d exceeds limit", nU)
	}
	n := int(nU)
	if cap(*scratch) < n {
		*scratch = make([]byte, n)
	}
	buf := (*scratch)[:n]
	if _, err := io.ReadFull(br, buf); err != nil {
		return linkedFollowerCheckRec{}, err
	}
	var tail [48]byte
	if _, err := io.ReadFull(br, tail[:]); err != nil {
		return linkedFollowerCheckRec{}, err
	}
	return linkedFollowerCheckRec{
		rel:      string(buf),
		startOff: int64(binary.LittleEndian.Uint64(tail[0:8])),
		size:     int64(binary.LittleEndian.Uint64(tail[8:16])),
		wantSum:  hex.EncodeToString(tail[16:48]),
	}, nil
}

func verifyStreamedFileRanges(pieceDisk *sealedPieceIndexDisk, cache *sealedPieceCache, startOff, size int64, wantSum string) error {
	if size == 0 {
		if wantSum != emptyFileSHA256 {
			return sealedDataError{errors.New("empty file SHA-256 mismatch")}
		}
		return nil
	}
	h := sha256.New()
	var total int64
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
		total += int64(len(chunk))
		return nil
	}); err != nil {
		return err
	}
	if total != size || hex.EncodeToString(h.Sum(nil)) != wantSum {
		return sealedDataError{errors.New("sealed file contents do not match archive SHA-256")}
	}
	return nil
}

// checkSealedStream runs ebs-agent check on a format-4 sealed backup using
// bounded memory: spills inside opts.Scratch, restores to scratch, verifies
// every restored file, every hard-link follower's own piece ranges, and every
// metadata entry, removes scratch, and posts a signed recovery check report
// with no file paths.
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

	probeDir, err := scratchProbeDir(opts.Scratch)
	if err != nil {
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
			return nil, fmt.Errorf("create scratch folder %s: %w", opts.Scratch, err)
		}
	}
	keepScratchParent := false
	defer func() {
		if !keepScratchParent {
			for _, d := range createdScratchDirs {
				_ = os.Remove(d) // removes only if empty, deepest-first
			}
		}
	}()

	spilled, err := spillAndValidateFormat4(c, cfg, "host", id, ts, layout, opts.Scratch)
	if err != nil {
		return nil, err
	}
	defer spilled.Close()

	manifestSHA256, manifestHashErr := fetchSealedManifestSHA256(c, cfg.Datastore, "host", id, ts, cfg.MasterKey, manifest)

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

	openedStub := &openedSealedBackup{key: layout.key, keyUsed: layout.keyUsed}

	linkedPath := filepath.Join(spilled.dir, "linked_followers.bin")
	linkedRec, err := newLinkedFollowerRecorder(linkedPath)
	if err != nil {
		return nil, err
	}

	restoreRes, isDataErr, rerr := executeSpilledFormat4Restore(c, restoreCfg, id, ts, spilled, scratchDir, linkedRec, log)
	lCloseErr := linkedRec.Close()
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
		if res.ReportErr != nil {
			logf("could not send check report to server: %v", res.ReportErr)
		}
		return res, nil
	}
	if lCloseErr != nil {
		return nil, fmt.Errorf("flush linked followers check list: %w", lCloseErr)
	}

	if runtime.GOOS != "windows" {
		grantOwnerRead(scratchDir)
	}
	root, err := os.OpenRoot(scratchDir)
	if err != nil {
		return nil, fmt.Errorf("open scratch folder for verification: %w", err)
	}
	defer root.Close()

	failedSorter, err := newPathKindSorter(spilled.dir)
	if err != nil {
		return nil, err
	}
	defer failedSorter.Close()

	var (
		bytesVerified int64
		failedStep1   *diskPathSet
	)
	defer func() {
		if failedStep1 != nil {
			_ = failedStep1.Close()
		}
	}()

	// 1. Verify every restored file on disk against archive size + SHA-256.
	filesF, err := os.Open(spilled.filesPath)
	if err != nil {
		return nil, err
	}
	fbr := bufio.NewReaderSize(filesF, 64<<10)
	var scratch []byte
	for i := int64(0); i < spilled.summary.FileCount; i++ {
		rec, rerr := readSpilledFileRec(fbr, &scratch)
		if rerr != nil {
			_ = filesF.Close()
			return nil, rerr
		}
		sf := sealedFile{
			Path:   rec.rel,
			Size:   rec.size,
			SHA256: hex.EncodeToString(rec.wantSum[:]),
		}
		n, verr := verifySealedRestoredFile(root, sf)
		if verr != nil {
			if aerr := failedSorter.Add(sf.Path, 0); aerr != nil {
				_ = filesF.Close()
				return nil, aerr
			}
			if failedStep1 == nil {
				var serr error
				failedStep1, serr = newDiskPathSet(spilled.dir)
				if serr != nil {
					_ = filesF.Close()
					return nil, serr
				}
			}
			if aerr := failedStep1.Add(sf.Path); aerr != nil {
				_ = filesF.Close()
				return nil, aerr
			}
			logf("check failed for %s: %v", sf.Path, verr)
			continue
		}
		bytesVerified += n
	}
	if err := expectEOF(fbr, "spilled file list"); err != nil {
		_ = filesF.Close()
		return nil, err
	}
	_ = filesF.Close()

	// 2. Verify every hard-link follower's OWN piece ranges on the server,
	// because linking to the leader on disk never read the follower's pieces.
	if linkedRec.count > 0 {
		if failedStep1 != nil {
			if ferr := failedStep1.Freeze(); ferr != nil {
				return nil, ferr
			}
		}
		cache := newSealedPieceCache(c, cfg.Datastore, spilled.layout.key, sealedPieceCacheCap)
		lf, err := os.Open(linkedPath)
		if err != nil {
			return nil, err
		}
		lbr := bufio.NewReaderSize(lf, 64<<10)
		for i := int64(0); i < linkedRec.count; i++ {
			rec, rerr := readLinkedFollowerCheckRec(lbr, &scratch)
			if rerr != nil {
				_ = lf.Close()
				return nil, rerr
			}
			if verr := verifyStreamedFileRanges(spilled.pieceDisk, cache, rec.startOff, rec.size, rec.wantSum); verr != nil {
				if !isSealedDataErr(verr) {
					_ = lf.Close()
					return nil, verr
				}
				if aerr := failedSorter.Add(rec.rel, 0); aerr != nil {
					_ = lf.Close()
					return nil, aerr
				}
				alreadyFailed := false
				if failedStep1 != nil {
					var cerr error
					alreadyFailed, cerr = failedStep1.Contains(rec.rel)
					if cerr != nil {
						_ = lf.Close()
						return nil, cerr
					}
				}
				if !alreadyFailed && bytesVerified >= rec.size {
					bytesVerified -= rec.size
				}
				logf("check failed for %s: %v", rec.rel, verr)
			}
		}
		if err := expectEOF(lbr, "linked followers check list"); err != nil {
			_ = lf.Close()
			return nil, err
		}
		_ = lf.Close()
	}

	// 3. Verify every metadata item's type on disk.
	metaF, err := os.Open(spilled.metaPath)
	if err != nil {
		return nil, err
	}
	mbr := bufio.NewReaderSize(metaF, 64<<10)
	for i := int64(0); i < spilled.metaWrittenCount; i++ {
		e, rerr := readSpilledMetaSeq(mbr, &scratch)
		if rerr != nil {
			_ = metaF.Close()
			return nil, fmt.Errorf("read spilled metadata %d of %d: %w", i+1, spilled.metaWrittenCount, rerr)
		}
		if merr := verifyRestoredMetaType(root, e); merr != nil {
			if aerr := failedSorter.Add(e.Path, 0); aerr != nil {
				_ = metaF.Close()
				return nil, aerr
			}
			logf("metadata check failed for %s: %v", e.Path, merr)
		}
	}
	if err := expectEOF(mbr, "spilled metadata"); err != nil {
		_ = metaF.Close()
		return nil, err
	}
	_ = metaF.Close()

	// Deduplicate failed paths so a single file is never double-counted.
	var failedCount int64
	var lastFailed string
	haveFailed := false
	if err := failedSorter.Merge(func(p string, _ byte, _ uint64) error {
		if !haveFailed || p != lastFailed {
			failedCount++
			lastFailed = p
			haveFailed = true
		}
		return nil
	}); err != nil {
		return nil, err
	}

	leftOffCount := int64(restoreRes.LeftOffTotal()) + spilled.metaProblemCount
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
