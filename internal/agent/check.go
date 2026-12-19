package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// CheckOptions configures one agent-side recovery check (ebs-agent check).
type CheckOptions struct {
	BackupTime string // snapshot timestamp to check; empty means latest
	Scratch    string // parent directory for temporary restore; empty means system temp dir
	Keep       bool   // keep the scratch folder after the check finishes
}

// CheckResult summarizes one agent-side recovery check.
type CheckResult struct {
	BackupID     string         `json:"backup_id"`
	BackupTime   string         `json:"backup_time"`
	ScratchDir   string         `json:"scratch_dir,omitempty"`
	Kept         bool           `json:"kept,omitempty"`
	FilesChecked int64          `json:"files_checked"`
	FilesTotal   int64          `json:"files_total"`
	BytesChecked int64          `json:"bytes_checked"`
	Duration     time.Duration  `json:"duration"`
	Outcome      string         `json:"outcome"` // all_came_back, left_off, failed
	FailedPaths  []string       `json:"failed_paths,omitempty"`
	FailedCount  int64          `json:"failed_count"`
	LeftOffCount int64          `json:"left_off_count"`
	Summary      string         `json:"summary"`
	Restore      *RestoreResult `json:"-"`
	ReportErr    error          `json:"-"`
	// CleanupErr is set when the scratch folder, which holds restored files,
	// could not be removed. The command then fails and names the folder.
	CleanupErr error `json:"-"`
}

// scratchBytesPerEntry is what a file system spends on each restored file and
// folder beyond its contents (a block and its bookkeeping), counted in the
// free-space check so many small files cannot fill a disk that passed it.
const scratchBytesPerEntry = 4096

// diskFreeBytes returns available bytes on the filesystem holding path.
// Swapped in tests to exercise low-space refusal without filling a disk.
var diskFreeBytes = platformDiskFreeBytes

// diskFreeInodes returns the free inodes on the filesystem holding path, and
// whether the filesystem reports them at all. Swapped in tests.
var diskFreeInodes = platformDiskFreeInodes

// removeScratch removes Check's scratch folder. Swapped in tests to make the
// removal fail.
var removeScratch = removeScratchDir

// Check restores a backup into a fresh scratch folder using Restore, verifies
// every restored file's contents and every metadata item's type on disk,
// removes the scratch folder (unless opts.Keep), and reports a recovery check
// record to POST /api/checks/...
//
// Pre-flight failures (connection error, bad key, tampered manifest, or not
// enough free space on the scratch disk) return an error before anything is
// written. Once the backup's contents are tested, a check that finds damaged
// files returns a populated CheckResult (Outcome == "failed") and a nil error
// so the CLI can print the result, report to the server, and exit 1.
func Check(cfg Config, opts CheckOptions, log func(string)) (*CheckResult, error) {
	start := time.Now()

	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	restoreCfg := cfg
	restoreCfg.BackupID = id
	restoreCfg.PreHooks = nil
	restoreCfg.PostHooks = nil
	restoreCfg.Overwrite = false

	client := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)

	manifestSpillParent := ""
	if opts.Scratch != "" {
		if fi, serr := os.Stat(opts.Scratch); serr == nil && fi.IsDir() {
			manifestSpillParent = opts.Scratch
		}
	}
	manifest, resolvedTS, ms, err := streamAndClassifyManifest(client, cfg.Datastore, "host", id, opts.BackupTime, manifestSpillParent)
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
		return checkSealedStream(client, restoreCfg, cfg, opts, id, resolvedTS, manifest, start, log)
	}
	if manifest.PathFormat == chunkfmt.PathFormatSealed {
		if !hasSealKeySource(cfg) {
			_ = ms.Close()
			return nil, ErrSealKeyRequired
		}
		if err := ms.materializeSealedFiles(manifest); err != nil {
			return nil, err
		}
		prep, err := prepareAnyRestoreWithManifest(client, cfg, id, resolvedTS, manifest, runtime.GOOS != "windows", nil, "check")
		if err != nil {
			return nil, err
		}
		return checkSealed(client, restoreCfg, cfg, opts, id, prep, start, log)
	}
	if ms.firstSealed != nil {
		fn := ms.firstSealed.Filename
		_ = ms.Close()
		return nil, fmt.Errorf("refusing to restore: manifest contains sealed backup file %q under path format %d", fn, manifest.PathFormat)
	}
	if hasSealKeySource(cfg) {
		_ = ms.Close()
		return nil, unsealedBackupWithKeyErr(cfg, "check")
	}
	return checkUnsealedStream(client, restoreCfg, cfg, opts, id, resolvedTS, manifest, ms, start, log)
}

// fetchManifestSHA256 downloads the snapshot's raw index.json bytes and hashes
// them the same way the server's RecordCheck does. When masterKey is supplied,
// the raw bytes are also signature-checked so a server cannot substitute a
// different manifest on the file download route.
func fetchManifestSHA256(c *client, ds, typ, id, ts string, masterKey []byte) (string, error) {
	raw, err := c.GetFile(ds, typ, id, ts, "index.json")
	if err != nil {
		return "", fmt.Errorf("download raw index.json: %w", err)
	}
	m, err := chunkfmt.ParseManifest(raw)
	if err != nil {
		return "", fmt.Errorf("parse raw index.json: %w", err)
	}
	if len(masterKey) == 32 {
		var mk chunkfmt.MasterKey
		copy(mk[:], masterKey)
		if verr := chunkfmt.EnforceManifestSignature(m, mk.HMACKey(), true); verr != nil {
			return "", fmt.Errorf("raw index.json signature invalid: %w", verr)
		}
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// reportUnlessLeftBehind reports the result, except a pass whose scratch folder
// with the restored files could not be removed: that is not reported, so the
// server never shows it as a pass. A failure is always reported.
func reportUnlessLeftBehind(c *client, cfg Config, id, ts, manifestSHA256 string, manifestErr error, res *CheckResult) error {
	if res.CleanupErr != nil && res.Outcome == DryRunAllCameBack {
		return errors.New("not sent, because the scratch folder could not be removed")
	}
	return sendCheckReport(c, cfg, id, ts, manifestSHA256, manifestErr, res)
}

func sendCheckReport(c *client, cfg Config, id, ts, manifestSHA256 string, manifestErr error, res *CheckResult) error {
	if manifestErr != nil {
		return manifestErr
	}
	now := time.Now().UTC().Truncate(time.Second)
	keyUsed, keyProof := "", ""
	if len(cfg.MasterKey) == 32 {
		keyUsed = "recovery_key"
		keyProof = base64.StdEncoding.EncodeToString(chunkfmt.CheckReportProof(cfg.MasterKey, chunkfmt.CheckReportProofInput{
			Datastore: cfg.Datastore, BackupType: "host", BackupID: id, BackupTime: ts,
			ManifestSHA256: manifestSHA256, Outcome: res.Outcome, Sample: false,
			FilesChecked: res.FilesChecked, FilesTotal: res.FilesTotal,
			ClaimedAt: now.Format(time.RFC3339),
		}))
	}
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
		FailedPaths:    res.FailedPaths,
		FailedCount:    res.FailedCount,
		LeftOffCount:   res.LeftOffCount,
		Summary:        res.Summary,
		KeyUsed:        keyUsed,
		KeyProof:       keyProof,
	})
}

// verifyRestoredFile reads back rel from root and confirms its size and every
// chunk slice's SHA-256 match the validated .didx entries.
func verifyRestoredFile(root *os.Root, rel string, entries []chunkfmt.DynamicEntry) (int64, error) {
	expectedSize, err := indexDataSize(entries)
	if err != nil {
		return 0, err
	}
	name := filepath.FromSlash(rel)
	fi, err := root.Lstat(name)
	if err != nil {
		return 0, fmt.Errorf("missing restored file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("expected regular file, got mode %v", fi.Mode())
	}
	if fi.Size() != expectedSize {
		return 0, fmt.Errorf("size %d does not match backup size %d", fi.Size(), expectedSize)
	}
	fh, err := root.Open(name)
	if err != nil {
		return 0, fmt.Errorf("open restored file: %w", err)
	}
	defer fh.Close()

	var prevEnd uint64
	for _, e := range entries {
		wantLen := e.EndOffset - prevEnd
		if wantLen > math.MaxInt64 {
			return 0, errSizeMismatch
		}
		h := sha256.New()
		n, cerr := io.CopyN(h, fh, int64(wantLen))
		if cerr != nil || uint64(n) != wantLen {
			return 0, fmt.Errorf("short read verifying contents: %w", cerr)
		}
		if !bytes.Equal(h.Sum(nil), e.Digest[:]) {
			return 0, errors.New("restored file contents do not match the backup's checksum")
		}
		prevEnd = e.EndOffset
	}
	var extra [1]byte
	if n, _ := fh.Read(extra[:]); n > 0 {
		return 0, errors.New("restored file has trailing bytes beyond backup size")
	}
	return expectedSize, nil
}

// verifyRestoredMetaType confirms an item from the metadata list exists under
// root with the recorded type. Symbolic links are skipped on Windows because
// Restore skips them there (and records them in LeftOff).
func verifyRestoredMetaType(root *os.Root, e metaEntry) error {
	if e.Kind == kindLink && runtime.GOOS == "windows" {
		return nil
	}
	fi, err := root.Lstat(filepath.FromSlash(e.Path))
	if err != nil {
		return fmt.Errorf("missing item: %w", err)
	}
	switch e.Kind {
	case kindFile:
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("expected file, got mode %v", fi.Mode())
		}
	case kindDir:
		if !fi.IsDir() {
			return fmt.Errorf("expected folder, got mode %v", fi.Mode())
		}
	case kindLink:
		if fi.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("expected symbolic link, got mode %v", fi.Mode())
		}
	}
	return nil
}

// extractFailedPath identifies the backup path named in a Restore error.
func extractFailedPath(err error, files []restoreFile, plan *restorePlan) string {
	msg := err.Error()
	for _, f := range files {
		if strings.HasPrefix(msg, f.rel+": ") || strings.Contains(msg, "refusing to restore "+f.rel+": ") || strings.Contains(msg, " "+f.name+":") {
			return f.rel
		}
	}
	if plan != nil {
		for _, p := range plan.links {
			if strings.HasPrefix(msg, p+": ") {
				return p
			}
		}
		for _, d := range plan.dirs {
			if strings.HasPrefix(msg, d+": ") {
				return d
			}
		}
	}
	return ""
}

// scratchProbeDir returns the existing directory whose filesystem should be
// checked for free space before creating the scratch folder.
func scratchProbeDir(scratch string) (string, error) {
	target := scratch
	if target == "" {
		target = os.TempDir()
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	cur := filepath.Clean(abs)
	for {
		fi, serr := os.Stat(cur)
		if serr == nil {
			if fi.IsDir() {
				return cur, nil
			}
			return "", fmt.Errorf("%s is not a folder", cur)
		}
		if !errors.Is(serr, fs.ErrNotExist) {
			return "", serr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", serr
		}
		cur = parent
	}
}

// requiredScratchBytes returns backupBytes + 10% headroom (rounded up).
func requiredScratchBytes(backupBytes uint64) uint64 {
	if backupBytes == 0 {
		return 0
	}
	headroom := (backupBytes + 9) / 10
	if backupBytes > math.MaxUint64-headroom {
		return math.MaxUint64
	}
	return backupBytes + headroom
}

// grantOwnerRead adds owner read access to every file, and owner read, write
// and search access to every folder, under dir. Folders are opened up before
// they are entered, so a folder with no permissions is walked too.
func grantOwnerRead(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, info.Mode().Perm()|0o700)
		} else {
			_ = os.Chmod(p, info.Mode().Perm()|0o400)
		}
		return nil
	})
}

// removeScratchDir deletes a scratch directory created by Check, relaxing
// read-only permissions restored from the backup if the first RemoveAll fails.
func removeScratchDir(dir string) error {
	if err := os.RemoveAll(dir); err == nil {
		return nil
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			_ = os.Chmod(p, 0o700)
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else if d.Type()&os.ModeSymlink == 0 {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

func formatBytesPlain(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.2f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.2f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
