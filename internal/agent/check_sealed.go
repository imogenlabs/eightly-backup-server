package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const maxManifestDownloadBytes = 16 << 20 // 16 MiB cap on raw index.json

// checkSealed runs ebs-agent check on an already-opened format-3 (sealed)
// backup: restores into a scratch folder, verifies every restored file's
// SHA-256 and metadata types, removes scratch (unless opts.Keep), and posts a
// recovery check report signed with seal_proof and carrying no file paths.
func checkSealed(client *client, restoreCfg, cfg Config, opts CheckOptions, id string, prep *preparedRestore, start time.Time, log func(string)) (*CheckResult, error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}

	ts := prep.timestamp
	opened := prep.sealed
	files := opened.archive.Files

	manifestSHA256, manifestHashErr := fetchSealedManifestSHA256(client, cfg.Datastore, "host", id, ts, cfg.MasterKey, opened.manifest)

	var realSize int64
	for _, f := range files {
		realSize = addDryRunSize(realSize, f.Size)
	}

	probeDir, err := scratchProbeDir(opts.Scratch)
	if err != nil {
		return nil, fmt.Errorf("check scratch folder: %w", err)
	}
	freeBytes, err := diskFreeBytes(probeDir)
	if err != nil {
		return nil, fmt.Errorf("check free space in %s: %w", probeDir, err)
	}
	entries := uint64(len(prep.meta))
	if n := uint64(len(files)); n > entries {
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

	restoreRes, rerr := restorePrepared(restoreCfg, client, id, prep, scratchDir, log)
	if rerr != nil {
		if prep.sealedSrc == nil || prep.sealedSrc.backupErr == nil {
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
		if checkedFiles < int64(len(files)) {
			checkedFiles++
		}
		res := &CheckResult{
			BackupID:     id,
			BackupTime:   ts,
			ScratchDir:   scratchDir,
			Kept:         opts.Keep,
			FilesChecked: checkedFiles,
			FilesTotal:   int64(len(files)),
			BytesChecked: bytesWritten,
			Duration:     time.Since(start),
			Outcome:      DryRunFailed,
			FailedPaths:  nil, // never record or send paths for sealed backups
			FailedCount:  1,
			LeftOffCount: leftOff,
			Summary:      sealedAgentCheckSummary(DryRunFailed, int64(len(files)), 1),
			Restore:      restoreRes,
		}
		res.CleanupErr = cleanup()
		res.ReportErr = reportSealedUnlessLeftBehind(client, cfg, id, ts, manifestSHA256, manifestHashErr, opened, res)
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
	defer root.Close()

	failedSet := map[string]bool{}
	markFailed := func(p string) {
		failedSet[p] = true
	}

	var bytesVerified int64
	for i, f := range files {
		n, verr := verifySealedRestoredFile(root, f)
		if verr != nil {
			markFailed(f.Path)
			logf("check failed for %s: %v", f.Path, verr)
			continue
		}
		// Hard-link followers are linked to their leader on disk without
		// reading their own piece ranges; fetch and verify their own pieces
		// now so missing/corrupt follower-only pieces cannot pass unnoticed.
		if prep.sealedSrc != nil && !prep.sealedSrc.verifiedFiles[i] && len(opened.ranges[i]) > 0 {
			if rerr := prep.sealedSrc.verifyFileRanges(i); rerr != nil {
				if !isSealedDataErr(rerr) {
					return nil, rerr
				}
				markFailed(f.Path)
				logf("check failed for %s: %v", f.Path, rerr)
				continue
			}
		}
		bytesVerified += n
	}

	if prep.meta != nil {
		metaPaths := make([]string, 0, len(prep.meta))
		for p := range prep.meta {
			metaPaths = append(metaPaths, p)
		}
		sort.Strings(metaPaths)
		for _, p := range metaPaths {
			e := prep.meta[p]
			if merr := verifyRestoredMetaType(root, e); merr != nil {
				markFailed(e.Path)
				logf("metadata check failed for %s: %v", e.Path, merr)
			}
		}
	}

	failedCount := int64(len(failedSet))
	leftOffCount := int64(restoreRes.LeftOffTotal()) + int64(len(prep.metaProblems))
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
		FilesChecked: int64(len(files)),
		FilesTotal:   int64(len(files)),
		BytesChecked: bytesVerified,
		Duration:     time.Since(start),
		Outcome:      outcome,
		FailedPaths:  nil, // sealed backups never report failed paths
		FailedCount:  failedCount,
		LeftOffCount: leftOffCount,
		Summary:      sealedAgentCheckSummary(outcome, int64(len(files)), failedCount),
		Restore:      restoreRes,
	}
	_ = root.Close()
	res.CleanupErr = cleanup()
	res.ReportErr = reportSealedUnlessLeftBehind(client, cfg, id, ts, manifestSHA256, manifestHashErr, opened, res)
	if res.ReportErr != nil {
		logf("could not send check report to server: %v", res.ReportErr)
	}
	return res, nil
}

func fetchSealedManifestSHA256(c *client, ds, typ, id, ts string, masterKey []byte, openedManifest *chunkfmt.Manifest) (string, error) {
	rc, err := c.GetFileStream(ds, typ, id, ts, "index.json")
	if err != nil {
		return "", fmt.Errorf("download raw index.json: %w", err)
	}
	defer rc.Close()

	h := sha256.New()
	tr := io.TeeReader(rc, h)
	var files []chunkfmt.ManifestFile
	m, err := decodeManifestStream(tr, "index.json", func(mf chunkfmt.ManifestFile) error {
		files = append(files, mf)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("parse raw index.json: %w", err)
	}
	// Drain any trailing whitespace so the SHA-256 covers the exact raw bytes
	// on disk, capping trailing bytes to prevent an unbounded flood.
	if _, err := io.Copy(io.Discard, &capReader{r: tr, left: maxManifestRecordBytes}); err != nil {
		return "", fmt.Errorf("read raw index.json trailing bytes: %w", err)
	}
	m.Files = files
	if !chunkfmt.IsSealedPathFormat(m.PathFormat) {
		return "", fmt.Errorf("raw index.json has path format %d, expected sealed format", m.PathFormat)
	}
	if err := checkSealedManifestMatch(openedManifest, m); err != nil {
		return "", err
	}
	if len(masterKey) == 32 {
		var mk chunkfmt.MasterKey
		copy(mk[:], masterKey)
		if verr := chunkfmt.EnforceManifestSignature(m, mk.HMACKey(), true); verr != nil {
			return "", fmt.Errorf("raw index.json signature invalid: %w", verr)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkSealedManifestMatch verifies that the raw index.json whose SHA-256 will
// be signed matches the manifest that opened and restored the sealed backup.
func checkSealedManifestMatch(want, got *chunkfmt.Manifest) error {
	if want == nil || got == nil {
		return errors.New("raw index.json cannot be compared with missing manifest")
	}
	if got.BackupType != want.BackupType ||
		got.BackupID != want.BackupID ||
		!got.BackupTime.Equal(want.BackupTime) ||
		got.PathFormat != want.PathFormat {
		return errors.New("raw index.json does not match the manifest used for restore")
	}
	if len(got.Files) != len(want.Files) {
		return errors.New("raw index.json file list does not match the manifest used for restore")
	}
	wantFiles := make(map[string]chunkfmt.ManifestFile, len(want.Files))
	for _, f := range want.Files {
		if _, dup := wantFiles[f.Filename]; dup {
			return errors.New("manifest used for restore has duplicate file entries")
		}
		wantFiles[f.Filename] = f
	}
	seenGot := make(map[string]struct{}, len(got.Files))
	for _, gf := range got.Files {
		if _, dup := seenGot[gf.Filename]; dup {
			return errors.New("raw index.json has duplicate file entries")
		}
		seenGot[gf.Filename] = struct{}{}
		wf, ok := wantFiles[gf.Filename]
		if !ok || gf.Size != wf.Size || gf.CSum != wf.CSum {
			return errors.New("raw index.json file entry does not match the manifest used for restore")
		}
	}
	return nil
}

func verifySealedRestoredFile(root *os.Root, f sealedFile) (int64, error) {
	name := filepath.FromSlash(f.Path)
	fi, err := root.Lstat(name)
	if err != nil {
		return 0, fmt.Errorf("missing restored file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("expected regular file, got mode %v", fi.Mode())
	}
	if fi.Size() != f.Size {
		return 0, fmt.Errorf("size %d does not match archive size %d", fi.Size(), f.Size)
	}
	fh, err := root.Open(name)
	if err != nil {
		return 0, fmt.Errorf("open restored file: %w", err)
	}
	defer fh.Close()

	h := sha256.New()
	n, err := io.Copy(h, fh)
	if err != nil {
		return 0, fmt.Errorf("read restored file: %w", err)
	}
	if n != f.Size {
		return 0, fmt.Errorf("read %d bytes, expected %d", n, f.Size)
	}
	if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return 0, errors.New("restored file contents do not match archive SHA-256")
	}
	return f.Size, nil
}

// sealedAgentCheckSummary returns a fixed summary naming no file.
func sealedAgentCheckSummary(outcome string, filesTotal, failedCount int64) string {
	switch outcome {
	case DryRunFailed:
		return fmt.Sprintf("%d of %d file(s) did not match", failedCount, filesTotal)
	case DryRunLeftOff:
		return fmt.Sprintf("all %d file(s) restored and matched; some permissions or details were left off", filesTotal)
	default:
		return fmt.Sprintf("all %d file(s) restored and matched", filesTotal)
	}
}

func reportSealedUnlessLeftBehind(c *client, cfg Config, id, ts, manifestSHA256 string, manifestErr error, opened *openedSealedBackup, res *CheckResult) error {
	if res.CleanupErr != nil && res.Outcome != DryRunFailed {
		return errors.New("not sent, because the scratch folder could not be removed")
	}
	if manifestErr != nil {
		return manifestErr
	}
	now := time.Now().UTC().Truncate(time.Second)
	sig := chunkfmt.SignSealedCheckReport(opened.key, chunkfmt.SealedCheckReportInput{
		Datastore:      cfg.Datastore,
		BackupType:     "host",
		BackupID:       id,
		BackupTime:     ts,
		ManifestSHA256: manifestSHA256,
		Outcome:        res.Outcome,
		Sample:         false,
		FilesChecked:   res.FilesChecked,
		FilesTotal:     res.FilesTotal,
		ClaimedAt:      now.Format(time.RFC3339),
		KeyUsed:        opened.keyUsed,
	})
	ms := res.Duration.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	return c.ReportCheck(cfg.Datastore, "host", id, ts, CheckReport{
		ManifestSHA256: manifestSHA256,
		Kind:           "recovery",
		ClaimedAt:      &now,
		FilesChecked:   res.FilesChecked,
		FilesTotal:     res.FilesTotal,
		Sample:         false,
		BytesChecked:   res.BytesChecked,
		DurationMS:     ms,
		Outcome:        res.Outcome,
		FailedPaths:    nil,
		FailedCount:    res.FailedCount,
		LeftOffCount:   res.LeftOffCount,
		Summary:        sealedAgentCheckSummary(res.Outcome, res.FilesTotal, res.FailedCount),
		KeyUsed:        opened.keyUsed,
		KeyProof:       "",
		SealProof:      base64.StdEncoding.EncodeToString(sig),
	})
}
