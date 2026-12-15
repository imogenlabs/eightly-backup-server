package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// CheckKind distinguishes the two kinds of backup checks kept apart everywhere:
// storage checks (every chunk present and unchanged) and recovery checks (the
// backup is put back together and compared with what it recorded).
type CheckKind string

const (
	CheckKindStorage  CheckKind = "storage"
	CheckKindRecovery CheckKind = "recovery"
)

// CheckOutcome reports the result of a backup check.
type CheckOutcome string

const (
	CheckOutcomeAllCameBack   CheckOutcome = "all_came_back"
	CheckOutcomeLeftOff       CheckOutcome = "left_off"
	CheckOutcomeFailed        CheckOutcome = "failed"
	CheckOutcomeCouldNotCheck CheckOutcome = "could_not_check"
)

// CheckRecord is one recorded storage or recovery check of a backup snapshot.
type CheckRecord struct {
	Datastore      string       `json:"datastore"`
	BackupType     string       `json:"backup_type"`
	BackupID       string       `json:"backup_id"`
	BackupTime     string       `json:"backup_time"`
	ManifestSHA256 string       `json:"manifest_sha256"`
	Kind           CheckKind    `json:"kind"`
	Reporter       string       `json:"reporter"`
	ReceivedAt     time.Time    `json:"received_at"`
	ClaimedAt      *time.Time   `json:"claimed_at,omitempty"`
	FilesChecked   int64        `json:"files_checked"`
	FilesTotal     int64        `json:"files_total"`
	Sample         bool         `json:"sample"`
	BytesChecked   int64        `json:"bytes_checked"`
	DurationMS     int64        `json:"duration_ms"`
	Outcome        CheckOutcome `json:"outcome"`
	FailedPaths    []string     `json:"failed_paths,omitempty"`
	FailedCount    int64        `json:"failed_count"`
	LeftOffCount   int64        `json:"left_off_count"`
	Summary        string       `json:"summary,omitempty"`
	KeyUsed        string       `json:"key_used,omitempty"`
}

const (
	checksFile         = ".ebs-checks.json"
	maxChecksPerBackup = 10
	// MaxFailedPaths caps how many failed file paths are stored per check record.
	MaxFailedPaths   = 200
	maxFailedPathLen = 512
	maxSummaryLen    = 512
)

var (
	// ErrBackupNotFound is returned when the referenced backup snapshot does not exist.
	ErrBackupNotFound = errors.New("backup not found")
	// ErrManifestMismatch is returned when ManifestSHA256 does not match index.json.
	ErrManifestMismatch = errors.New("manifest hash does not match backup")
	// ErrInvalidCheck is returned when a CheckRecord fails validation.
	ErrInvalidCheck = errors.New("invalid check record")
)

// checksNow is the server clock used to stamp ReceivedAt, swappable in tests.
var checksNow = time.Now

var (
	checksLocksMu sync.Mutex
	checksLocks   = map[string]*sync.Mutex{}
)

func lockChecks(storeRoot string) func() {
	key := changeKey(storeRoot)
	checksLocksMu.Lock()
	m := checksLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		checksLocks[key] = m
	}
	checksLocksMu.Unlock()
	m.Lock()
	return m.Unlock
}

type checksFileData struct {
	Records map[string][]CheckRecord `json:"records"`
}

// ValidCheckKind reports whether k is a known CheckKind.
func ValidCheckKind(k CheckKind) bool {
	return k == CheckKindStorage || k == CheckKindRecovery
}

// ValidCheckOutcome reports whether o is a known CheckOutcome.
func ValidCheckOutcome(o CheckOutcome) bool {
	switch o {
	case CheckOutcomeAllCameBack, CheckOutcomeLeftOff, CheckOutcomeFailed, CheckOutcomeCouldNotCheck:
		return true
	default:
		return false
	}
}

func validKeyUsed(k string) bool {
	return k == "" || k == "password" || k == "recovery_key"
}

func validCheckSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	return !strings.ContainsAny(s, `/\`)
}

func confinedWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func sanitizeSummary(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(s)
	s = strings.TrimSpace(s)
	return truncateUTF8(s, maxSummaryLen)
}

func capFailedPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	n := len(paths)
	if n > MaxFailedPaths {
		n = MaxFailedPaths
	}
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = truncateUTF8(paths[i], maxFailedPathLen)
	}
	return out
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// RecordCheck validates rec against the backup snapshot in storeRoot and appends
// it to the datastore's .ebs-checks.json file. ReceivedAt is always set from the
// server clock. Keeps at most 10 newest records per backup (plus the newest
// standing recovery failure, the newest standing storage failure, the newest
// decisive recovery check, and the newest passing storage check pushed past
// the cap by non-decisive checks) and drops records for backups that no longer
// exist on disk.
func RecordCheck(storeRoot string, rec CheckRecord) error {
	if err := prepareCheck(storeRoot, &rec); err != nil {
		return err
	}
	return applyChecks(storeRoot, []CheckRecord{rec})
}

// RecordChecks saves several check records with one read and one write of the
// history, which a full verify of many backups needs. Records that fail
// validation are left out and their errors returned; the rest are saved.
func RecordChecks(storeRoot string, recs []CheckRecord) error {
	var errs []error
	ok := make([]CheckRecord, 0, len(recs))
	for i := range recs {
		rec := recs[i]
		if err := prepareCheck(storeRoot, &rec); err != nil {
			errs = append(errs, fmt.Errorf("%s/%s/%s: %w", rec.BackupType, rec.BackupID, rec.BackupTime, err))
			continue
		}
		ok = append(ok, rec)
	}
	if len(ok) > 0 {
		if err := applyChecks(storeRoot, ok); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// prepareCheck validates rec against the backup it names and fills in the
// fields the server decides.
func prepareCheck(storeRoot string, rec *CheckRecord) error {
	if !ValidCheckKind(rec.Kind) {
		return fmt.Errorf("%w: unknown check kind %q", ErrInvalidCheck, rec.Kind)
	}
	if !ValidCheckOutcome(rec.Outcome) {
		return fmt.Errorf("%w: unknown check outcome %q", ErrInvalidCheck, rec.Outcome)
	}
	if !validCheckSegment(rec.BackupType) || !validCheckSegment(rec.BackupID) || !validCheckSegment(rec.BackupTime) {
		return fmt.Errorf("%w: invalid backup path segments", ErrInvalidCheck)
	}
	if strings.TrimSpace(rec.Reporter) == "" {
		return fmt.Errorf("%w: reporter is required", ErrInvalidCheck)
	}
	if rec.FilesChecked < 0 || rec.FilesTotal < 0 || rec.BytesChecked < 0 ||
		rec.DurationMS < 0 || rec.FailedCount < 0 || rec.LeftOffCount < 0 {
		return fmt.Errorf("%w: counts and duration must be non-negative", ErrInvalidCheck)
	}
	if rec.FilesChecked > rec.FilesTotal {
		return fmt.Errorf("%w: files_checked exceeds files_total", ErrInvalidCheck)
	}
	if !validKeyUsed(rec.KeyUsed) {
		return fmt.Errorf("%w: invalid key_used %q", ErrInvalidCheck, rec.KeyUsed)
	}

	snapDir := filepath.Join(storeRoot, rec.BackupType, rec.BackupID, rec.BackupTime)
	if !confinedWithinRoot(storeRoot, snapDir) {
		return fmt.Errorf("%w: backup path escapes datastore root", ErrInvalidCheck)
	}
	manifestPath := filepath.Join(snapDir, "index.json")
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %s/%s/%s", ErrBackupNotFound, rec.BackupType, rec.BackupID, rec.BackupTime)
		}
		return fmt.Errorf("read backup manifest: %w", err)
	}

	sum := sha256.Sum256(manifestData)
	actualHash := hex.EncodeToString(sum[:])
	if strings.ToLower(strings.TrimSpace(rec.ManifestSHA256)) != actualHash {
		return fmt.Errorf("%w", ErrManifestMismatch)
	}
	rec.ManifestSHA256 = actualHash

	m, err := chunkfmt.ParseManifest(manifestData)
	if err != nil {
		// The server's own failure of a backup whose manifest is damaged is
		// kept, without paths, so the history shows it. Nothing else is.
		if rec.Reporter == "server" && rec.Outcome == CheckOutcomeFailed {
			rec.FailedPaths = nil
			m = &chunkfmt.Manifest{}
		} else {
			return fmt.Errorf("%w: backup manifest cannot be parsed", ErrInvalidCheck)
		}
	}
	if m.PathFormat == chunkfmt.PathFormatSealed && len(rec.FailedPaths) > 0 {
		return fmt.Errorf("%w: failed_paths not allowed on sealed backups", ErrInvalidCheck)
	}

	// Store what a recovery check really showed: one that rebuilt nothing has
	// not shown that anything comes back, and one of part of a backup is a
	// sample whatever the report says. (A storage check counts no files.)
	if rec.Kind == CheckKindRecovery {
		if rec.Outcome == CheckOutcomeAllCameBack && rec.FilesChecked == 0 {
			rec.Outcome = CheckOutcomeCouldNotCheck
			rec.Summary = "nothing in this backup could be rebuilt to test"
		}
		if rec.FilesChecked < rec.FilesTotal {
			rec.Sample = true
		}
	}

	// The server's own checks may carry the time they finished (a batched
	// verify saves them later); everyone else gets the time of receipt.
	if rec.Reporter != "server" || rec.ReceivedAt.IsZero() {
		rec.ReceivedAt = checksNow()
	}
	rec.ReceivedAt = rec.ReceivedAt.UTC()
	rec.FailedPaths = capFailedPaths(rec.FailedPaths)
	rec.Summary = sanitizeSummary(rec.Summary)
	return nil
}

// applyChecks adds prepared records to the history in one read and one write.
func applyChecks(storeRoot string, recs []CheckRecord) error {
	defer lockChecks(storeRoot)()

	fd, damaged, err := loadChecksFile(storeRoot)
	if err != nil {
		return err
	}
	if damaged {
		if err := keepDamagedChecks(storeRoot); err != nil {
			return err
		}
	}
	pruneGoneChecks(storeRoot, fd.Records)

	for _, rec := range recs {
		key := rec.BackupType + "/" + rec.BackupID + "/" + rec.BackupTime
		list := append([]CheckRecord{rec}, fd.Records[key]...)
		sortChecksNewestFirst(list)
		list = trimBackupChecks(list)
		fd.Records[key] = list
	}

	// Like verified.go, writing check bookkeeping does not call MarkChanged so
	// idle cleanup skips stay intact.
	err = writeJSON(filepath.Join(storeRoot, checksFile), fd)
	if afterChecksWrite != nil {
		afterChecksWrite()
	}
	return err
}

// afterChecksWrite lets a test count how often the history is rewritten.
var afterChecksWrite func()

// ListChecks returns all check records for the given backup group (type/id) in
// storeRoot, ordered newest first.
func ListChecks(storeRoot, backupType, backupID string) ([]CheckRecord, error) {
	if !validCheckSegment(backupType) || !validCheckSegment(backupID) {
		return []CheckRecord{}, nil
	}
	prefix := backupType + "/" + backupID + "/"

	defer lockChecks(storeRoot)()

	fd, err := loadChecksForRead(storeRoot)
	if err != nil {
		return nil, err
	}
	return collectChecks(storeRoot, fd.Records, func(k string) bool {
		return strings.HasPrefix(k, prefix)
	}), nil
}

// ListAllChecks returns every check record in storeRoot whose backup still
// exists, ordered newest first.
func ListAllChecks(storeRoot string) ([]CheckRecord, error) {
	defer lockChecks(storeRoot)()

	fd, err := loadChecksForRead(storeRoot)
	if err != nil {
		return nil, err
	}
	return collectChecks(storeRoot, fd.Records, nil), nil
}

// loadChecksFile reads the check history. A missing file is an empty history.
// A file that cannot be read returns the error; a file that reads but does not
// parse reports damaged, and the caller decides what to do with it.
func loadChecksFile(storeRoot string) (fd checksFileData, damaged bool, err error) {
	path := filepath.Join(storeRoot, checksFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return checksFileData{Records: map[string][]CheckRecord{}}, false, nil
	}
	if err != nil {
		return checksFileData{}, false, fmt.Errorf("read %s: %w", checksFile, err)
	}
	if err := json.Unmarshal(data, &fd); err != nil {
		log.Printf("[checks] %s is damaged and is not used: %v", checksFile, err)
		return checksFileData{Records: map[string][]CheckRecord{}}, true, nil
	}
	if fd.Records == nil {
		fd.Records = map[string][]CheckRecord{}
	}
	return fd, false, nil
}

// loadChecksForRead returns the check history. A file that cannot be read is
// an error and is left alone. A damaged file is first kept under a new name for
// diagnosis, then replaced with an empty history, so no record is ever lost.
func loadChecksForRead(storeRoot string) (checksFileData, error) {
	fd, damaged, err := loadChecksFile(storeRoot)
	if err != nil || !damaged {
		return fd, err
	}
	if err := keepDamagedChecks(storeRoot); err != nil {
		return fd, err
	}
	if err := writeJSON(filepath.Join(storeRoot, checksFile), fd); err != nil {
		log.Printf("[checks] could not start a new %s: %v", checksFile, err)
	}
	return fd, nil
}

// keepDamagedChecks moves a damaged check history aside under a timestamped name.
func keepDamagedChecks(storeRoot string) error {
	path := filepath.Join(storeRoot, checksFile)
	keep := path + ".damaged-" + checksNow().UTC().Format("20060102T150405.000000000Z")
	if err := os.Rename(path, keep); err != nil {
		return fmt.Errorf("keep damaged %s: %w", checksFile, err)
	}
	log.Printf("[checks] kept the damaged %s as %s", checksFile, filepath.Base(keep))
	return nil
}

func pruneGoneChecks(storeRoot string, records map[string][]CheckRecord) {
	for k := range records {
		if !validRecordKey(k) {
			delete(records, k)
			continue
		}
		if _, err := os.Stat(filepath.Join(storeRoot, filepath.FromSlash(k))); errors.Is(err, fs.ErrNotExist) {
			delete(records, k)
		}
	}
}

func collectChecks(storeRoot string, records map[string][]CheckRecord, match func(string) bool) []CheckRecord {
	keys := make([]string, 0, len(records))
	for k := range records {
		if !validRecordKey(k) {
			continue
		}
		if match != nil && !match(k) {
			continue
		}
		if _, err := os.Stat(filepath.Join(storeRoot, filepath.FromSlash(k))); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := []CheckRecord{}
	for _, k := range keys {
		out = append(out, records[k]...)
	}
	sortChecksNewestFirst(out)
	return out
}

func sortChecksNewestFirst(list []CheckRecord) {
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].ReceivedAt.After(list[j].ReceivedAt)
	})
}

// trimBackupChecks keeps the newest maxChecksPerBackup records for one backup.
// If the records being dropped include a recovery failure or left-off that is
// still standing (no decisive full recovery pass of that backup is newer than
// it in list), or a storage failure that is still standing (no passing storage
// check and no decisive full recovery pass of that backup is newer than it),
// the newest of each is kept at the end so readiness cannot forget it.
func trimBackupChecks(list []CheckRecord) []CheckRecord {
	if len(list) <= maxChecksPerBackup {
		return list
	}
	out := append([]CheckRecord(nil), list[:maxChecksPerBackup]...)
	// Records past the cap that readiness still needs, kept in list order
	// (newest first): a standing recovery failure, a standing storage failure,
	// the newest decisive recovery check, and the newest passing storage check
	// pushed past the cap by non-decisive checks (so a run of server
	// could_not_check records on a sealed backup cannot evict it even when a
	// decisive recovery check also exists).
	extra := map[int]bool{}
	for _, i := range []int{
		standingDroppedRecoveryIndex(list),
		standingDroppedStorageIndex(list),
		droppedDecisiveRecoveryIndex(list),
		droppedPassingStorageIndex(list),
	} {
		if i >= maxChecksPerBackup {
			extra[i] = true
		}
	}
	for i := maxChecksPerBackup; i < len(list); i++ {
		if extra[i] {
			out = append(out, list[i])
		}
	}
	return out
}

// droppedDecisiveRecoveryIndex returns the index of the newest recovery check
// that readiness treats as decisive (not could_not_check, not a keyless agent
// pass), or -1 if there is none.
func droppedDecisiveRecoveryIndex(list []CheckRecord) int {
	for i := range list {
		rec := &list[i]
		if rec.Kind == CheckKindRecovery && rec.Outcome != CheckOutcomeCouldNotCheck && !unprovenAgentPass(rec) {
			return i
		}
	}
	return -1
}

// droppedPassingStorageIndex returns the index of the newest decisive storage
// check when it passed (all_came_back), sits past maxChecksPerBackup, and
// fewer than maxChecksPerBackup decisive records are newer than it. This
// prevents repeated server could_not_check (or unproven) records on a sealed
// backup from evicting its passing storage check, even when a decisive
// recovery check also exists on that backup.
func droppedPassingStorageIndex(list []CheckRecord) int {
	decisiveBefore := 0
	for i := range list {
		rec := &list[i]
		if rec.Outcome == CheckOutcomeCouldNotCheck || unprovenAgentPass(rec) {
			continue
		}
		if rec.Kind == CheckKindStorage {
			if rec.Outcome == CheckOutcomeAllCameBack && i >= maxChecksPerBackup && decisiveBefore < maxChecksPerBackup {
				return i
			}
			return -1
		}
		decisiveBefore++
	}
	return -1
}

func standingDroppedRecoveryIndex(list []CheckRecord) int {
	for i := range list {
		rec := &list[i]
		if rec.Kind != CheckKindRecovery || rec.Outcome == CheckOutcomeCouldNotCheck || unprovenAgentPass(rec) {
			continue
		}
		if rec.Outcome == CheckOutcomeAllCameBack {
			if !rec.Sample {
				return -1
			}
			continue
		}
		if rec.Outcome != CheckOutcomeFailed && rec.Outcome != CheckOutcomeLeftOff {
			continue
		}
		if i < maxChecksPerBackup {
			return -1
		}
		return i
	}
	return -1
}

func standingDroppedStorageIndex(list []CheckRecord) int {
	for i := range list {
		rec := &list[i]
		switch rec.Kind {
		case CheckKindStorage:
			if rec.Outcome == CheckOutcomeCouldNotCheck {
				continue
			}
			if rec.Outcome == CheckOutcomeAllCameBack {
				return -1
			}
			if rec.Outcome != CheckOutcomeFailed {
				continue
			}
			if i < maxChecksPerBackup {
				return -1
			}
			return i
		case CheckKindRecovery:
			if isDecisiveFullRecoveryPass(rec) {
				return -1
			}
		}
	}
	return -1
}

func isDecisiveFullRecoveryPass(rec *CheckRecord) bool {
	return rec.Kind == CheckKindRecovery &&
		rec.Outcome == CheckOutcomeAllCameBack &&
		!rec.Sample &&
		!unprovenAgentPass(rec)
}
