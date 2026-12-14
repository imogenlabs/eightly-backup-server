package scheduler

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/tasks"
)

const (
	recoveryCheckReadBytesPerSec = 50 << 20 // 50 MiB/s low-priority read cap
	recoveryCheckSampleOverBytes = 50 << 30 // 50 GiB threshold before sampling
	recoveryCheckSampleFiles     = 200      // files checked when sampling
	recoveryCheckAlertMaxPaths   = 10       // max failed paths included in an alert
	pathFormatSealed             = 3        // sealed backup (server cannot open)
	// After a run that found nothing to check, try again after this gap rather
	// than a full schedule interval, and rather than on every one-minute tick.
	recoveryCheckEmptyRetry = 15 * time.Minute
)

// maybeRecoveryCheck launches the built-in recovery check for store when its
// schedule is due. When nothing is due (or the option is off), it reads nothing
// from the datastore.
func (s *Scheduler) maybeRecoveryCheck(store ds.Config, now time.Time) {
	if !s.recoveryCheckDueFor(store, now) {
		return
	}
	s.launch(store.Name+":recovery-check", "", func() bool { s.runRecoveryCheck(store); return true }, func(string, bool) error { return nil })
}

// RunRecoveryCheckNow starts a recovery check of store at once, whatever its
// schedule (the owner's "Test restore now"). It reports false when a check of
// the same datastore is already running, and starts nothing then.
func (s *Scheduler) RunRecoveryCheckNow(store ds.Config) bool {
	return s.launch(store.Name+":recovery-check", "", func() bool { s.runRecoveryCheck(store); return true }, func(string, bool) error { return nil })
}

// recordCheck saves one result; a test swaps it to make a save fail.
var recordCheck = bkp.RecordCheck

// dryRunRestore runs one dry-run recovery check; a test wraps it to inspect options.
var dryRunRestore = agent.DryRunRestore

// afterRecoveryTargetChecked lets a test act between checking a backup and
// recording the result, the moment a cleanup could remove that backup.
var afterRecoveryTargetChecked func(snapDir string)

// recoveryCheckDueFor reports whether the datastore's built-in recovery check
// schedule has come round. Follows the same in-memory caching and removable
// disk rules as cleanupDueFor so an idle datastore is never touched.
func (s *Scheduler) recoveryCheckDueFor(store ds.Config, now time.Time) bool {
	sched := store.EffectiveRecoveryCheck()
	if sched == ds.RecoveryCheckOff {
		return false
	}
	key := cleanupKey(store)
	if store.Removable {
		if !s.present(store.Path) {
			s.mu.Lock()
			s.recoveryAway[key] = true
			s.mu.Unlock()
			return false
		}
		disk := s.diskAt(store.Path)
		if disk == nil {
			return false
		}
		s.mu.Lock()
		was := s.recoveryDisk[key]
		swapped := was != nil && !os.SameFile(was, disk)
		s.recoveryDisk[key] = disk
		if s.recoveryAway[key] || swapped {
			delete(s.recoveryAway, key)
			delete(s.recoveryLast, key)
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	retryAt, waiting := s.recoveryRetryAt[key]
	last, seen := s.recoveryLast[key]
	s.mu.Unlock()
	if waiting {
		if now.Before(retryAt) {
			return false
		}
		s.mu.Lock()
		delete(s.recoveryRetryAt, key)
		s.mu.Unlock()
		return true
	}
	if !seen {
		last = lastBuiltinRecoveryCheck(store.Path)
		s.mu.Lock()
		s.recoveryLast[key] = last
		s.mu.Unlock()
	}
	return cleanupDue(last, now, scheduleInterval(sched))
}

func lastBuiltinRecoveryCheck(path string) *time.Time {
	st, _ := bkp.LoadState(path)
	if st == nil {
		return nil
	}
	return st.LastRecoveryCheck
}

type recoveryTarget struct {
	backupType string
	backupID   string
	backupTime string
	snapDir    string
}

func (s *Scheduler) runRecoveryCheck(store ds.Config) {
	// One test restore at a time across the server, so the datastores do not
	// all start reading at once (after an update, for example).
	s.recoveryOne <- struct{}{}
	defer func() { <-s.recoveryOne }()

	started := time.Now()
	s.mu.Lock()
	s.recoveryLast[cleanupKey(store)] = &started
	s.mu.Unlock()

	t := tasks.Default.Start(store.Name, "recovery-check", started)
	targets := latestFinishedSnapshots(store.Path, s.active)
	total := len(targets)

	var (
		hasKey    bool
		keyLoadOK bool
		masterKey []byte
	)
	if chunkfmt.MasterKeyExists(store.Path) {
		hasKey = true
		if mk, err := chunkfmt.LoadMasterKey(store.Path); err == nil {
			masterKey = mk[:]
			keyLoadOK = true
		} else {
			log.Printf("[scheduler] %s: recovery check could not load datastore key: %v", store.Name, err)
		}
	}

	src := bkp.NewDryRunSource(store.Path)
	var checked, failed, couldNot, unsaved int

	tasks.Default.Progress(t, 0, total, "starting recovery check", time.Now())
	for i, tgt := range targets {
		tasks.Default.Progress(t, i, total, fmt.Sprintf("checking %s/%s", tgt.backupType, tgt.backupID), time.Now())
		if isUploadingDir(tgt.snapDir, s.active) {
			continue
		}
		rec, ok := checkOneBackup(store, tgt, src, hasKey, keyLoadOK, masterKey)
		if !ok {
			continue
		}
		if afterRecoveryTargetChecked != nil {
			afterRecoveryTargetChecked(tgt.snapDir)
		}
		if rec.Outcome == bkp.CheckOutcomeFailed || rec.Outcome == bkp.CheckOutcomeLeftOff {
			// A backup that cleanup removed while it was being checked is gone,
			// not damaged: no failure, no alert.
			if _, err := os.Stat(tgt.snapDir); errors.Is(err, fs.ErrNotExist) {
				log.Printf("[scheduler] %s: %s/%s/%s was removed during its test restore; not counted",
					store.Name, tgt.backupType, tgt.backupID, tgt.backupTime)
				continue
			}
		}
		if err := recordCheck(store.Path, rec); err != nil {
			if _, serr := os.Stat(tgt.snapDir); errors.Is(err, bkp.ErrBackupNotFound) && errors.Is(serr, fs.ErrNotExist) {
				// Removed by cleanup while it was being checked: gone, not damaged.
				log.Printf("[scheduler] %s: %s/%s/%s was removed during its test restore; not counted",
					store.Name, tgt.backupType, tgt.backupID, tgt.backupTime)
				continue
			}
			if errors.Is(err, bkp.ErrBackupNotFound) {
				// The folder is still there but its index.json is gone: the
				// backup cannot be restored any more, whatever its files showed.
				rec.Outcome = bkp.CheckOutcomeFailed
				rec.FailedCount = 1
				rec.FailedPaths = nil
				rec.Summary = "the backup's index.json disappeared; it cannot be restored"
			}
			// A result that could not be saved does not count as this week's
			// test restore, so the run is retried soon. A failure still alerts.
			log.Printf("[scheduler] %s: could not record recovery check for %s/%s/%s: %v",
				store.Name, tgt.backupType, tgt.backupID, tgt.backupTime, err)
			if rec.Outcome == bkp.CheckOutcomeFailed || rec.Outcome == bkp.CheckOutcomeLeftOff {
				s.alertRecoveryCheck(store, rec)
			}
			unsaved++
			continue
		}
		checked++
		switch rec.Outcome {
		case bkp.CheckOutcomeFailed, bkp.CheckOutcomeLeftOff:
			if rec.Outcome == bkp.CheckOutcomeFailed {
				failed++
			}
			s.alertRecoveryCheck(store, rec)
		case bkp.CheckOutcomeCouldNotCheck:
			couldNot++
		}
	}

	if checked == 0 || unsaved > 0 {
		// Nothing to check yet (a new datastore, or every backup still
		// arriving), or a result could not be saved. Do not count this as the
		// week's test restore: try again within recoveryCheckEmptyRetry.
		// When results keep failing to save, back off: 15 minutes, then 30,
		// 60 and so on up to a day, counted from the end of this run.
		key := cleanupKey(store)
		s.mu.Lock()
		gap := recoveryCheckEmptyRetry
		if unsaved > 0 {
			s.recoveryUnsaved[key]++
			for i := 1; i < s.recoveryUnsaved[key] && gap < 24*time.Hour; i++ {
				gap *= 2
			}
			if gap > 24*time.Hour {
				gap = 24 * time.Hour
			}
		}
		s.recoveryRetryAt[key] = time.Now().Add(gap)
		delete(s.recoveryLast, key)
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		delete(s.recoveryRetryAt, cleanupKey(store))
		delete(s.recoveryUnsaved, cleanupKey(store))
		s.mu.Unlock()
		if err := bkp.RecordRecoveryCheckRun(store.Path, time.Now()); err != nil {
			log.Printf("[scheduler] %s: could not record last recovery check time: %v", store.Name, err)
		}
	}
	tasks.Default.Finish(t, nil, time.Now())
	tasks.Default.Progress(t, total, total, fmt.Sprintf("%d checked, %d failed, %d could not check", checked, failed, couldNot), time.Now())
	log.Printf("[scheduler] %s: recovery check complete (%d checked, %d failed, %d could not check)", store.Name, checked, failed, couldNot)
}

func checkOneBackup(store ds.Config, tgt recoveryTarget, src *bkp.DryRunSource, hasKey, keyLoadOK bool, masterKey []byte) (bkp.CheckRecord, bool) {
	manifestData, err := os.ReadFile(filepath.Join(tgt.snapDir, "index.json"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return bkp.CheckRecord{}, false
		}
		log.Printf("[scheduler] %s: read manifest %s/%s/%s: %v", store.Name, tgt.backupType, tgt.backupID, tgt.backupTime, err)
		return bkp.CheckRecord{}, false
	}
	sum := sha256.Sum256(manifestData)
	manifestHash := hex.EncodeToString(sum[:])

	rec := bkp.CheckRecord{
		Datastore:      store.Name,
		BackupType:     tgt.backupType,
		BackupID:       tgt.backupID,
		BackupTime:     tgt.backupTime,
		ManifestSHA256: manifestHash,
		Kind:           bkp.CheckKindRecovery,
		Reporter:       "server",
	}

	m, err := chunkfmt.ParseManifest(manifestData)
	if err != nil {
		rec.Outcome = bkp.CheckOutcomeFailed
		rec.FailedCount = 1
		rec.Summary = "backup manifest could not be parsed"
		return rec, true
	}

	if m.PathFormat == pathFormatSealed {
		rec.Outcome = bkp.CheckOutcomeCouldNotCheck
		rec.Summary = "this backup is sealed; only the machine with its passphrase can run a recovery check"
		return rec, true
	}
	if m.PathFormat != 0 && m.PathFormat != chunkfmt.PathFormatEscaped {
		rec.Outcome = bkp.CheckOutcomeCouldNotCheck
		rec.Summary = fmt.Sprintf("this backup uses path format %d, which this server cannot check", m.PathFormat)
		return rec, true
	}
	if !hasKey {
		rec.Outcome = bkp.CheckOutcomeCouldNotCheck
		rec.Summary = "datastore has no encryption key yet"
		return rec, true
	}
	if !keyLoadOK {
		rec.Outcome = bkp.CheckOutcomeCouldNotCheck
		rec.Summary = "could not load the datastore key"
		return rec, true
	}
	if m.Signature == "" && !chunkfmt.RequireSignedManifests() {
		// Made before backups were signed. Verify accepts it unless signed
		// backups are required, and a restore cannot authenticate it, so it is
		// not tested; that is not a failure.
		rec.Outcome = bkp.CheckOutcomeCouldNotCheck
		rec.Summary = "this backup was made before backups were signed, so it cannot be test-restored; the next backup can be"
		return rec, true
	}
	if isDiskImageOnlyManifest(m) {
		rec.Outcome = bkp.CheckOutcomeCouldNotCheck
		rec.Summary = "disk image backups are checked by storage verify rather than file recovery check"
		return rec, true
	}

	start := time.Now()
	res, err := dryRunRestore(src, agent.DryRunOptions{
		Datastore:       store.Name,
		BackupType:      tgt.backupType,
		BackupID:        tgt.backupID,
		BackupTime:      tgt.backupTime,
		MasterKey:       masterKey,
		SampleOverBytes: recoveryCheckSampleOverBytes,
		SampleFiles:     recoveryCheckSampleFiles,
		SampleSeed:      uint64(start.UnixNano()),
		ReadBytesPerSec: recoveryCheckReadBytesPerSec,
	})
	if _, serr := os.Stat(tgt.snapDir); errors.Is(serr, fs.ErrNotExist) {
		// Pruned while the check was running.
		return bkp.CheckRecord{}, false
	}
	if err != nil {
		rec.Outcome = bkp.CheckOutcomeFailed
		rec.FailedCount = 1
		rec.DurationMS = maxInt64(0, time.Since(start).Milliseconds())
		rec.Summary = err.Error()
		return rec, true
	}

	rec.FilesChecked = res.FilesChecked
	rec.FilesTotal = res.FilesTotal
	rec.Sample = res.Sample
	if n := diskImageCount(m); n > 0 {
		// The file check does not rebuild disk images, so a backup that also
		// holds one was only partly checked: count the images as not checked.
		rec.FilesTotal += int64(n)
		rec.Sample = true
	}
	rec.BytesChecked = res.BytesChecked
	rec.DurationMS = maxInt64(0, res.Duration.Milliseconds())
	rec.FailedCount = int64(len(res.Failed))
	rec.LeftOffCount = int64(len(res.MetaProblems))
	rec.Summary = res.Summary()
	if n := diskImageCount(m); n > 0 {
		rec.Summary += fmt.Sprintf("; %d disk image(s) not rebuilt (storage verify covers them)", n)
	}
	if len(res.Failed) > 0 {
		paths := make([]string, 0, len(res.Failed))
		for _, f := range res.Failed {
			paths = append(paths, f.Path)
		}
		rec.FailedPaths = paths
	}
	switch res.Outcome {
	case agent.DryRunAllCameBack:
		rec.Outcome = bkp.CheckOutcomeAllCameBack
	case agent.DryRunLeftOff:
		rec.Outcome = bkp.CheckOutcomeLeftOff
	default:
		rec.Outcome = bkp.CheckOutcomeFailed
	}
	return rec, true
}

// diskImageCount is how many disk images (.fidx) the backup holds.
func diskImageCount(m *chunkfmt.Manifest) int {
	n := 0
	for _, mf := range m.Files {
		if strings.HasSuffix(strings.ToLower(mf.Filename), ".fidx") {
			n++
		}
	}
	return n
}

func isDiskImageOnlyManifest(m *chunkfmt.Manifest) bool {
	hasFidx, hasDidx := false, false
	for _, mf := range m.Files {
		lower := strings.ToLower(mf.Filename)
		if strings.HasSuffix(lower, ".fidx") {
			hasFidx = true
		} else if strings.HasSuffix(lower, ".didx") {
			hasDidx = true
		}
	}
	return hasFidx && !hasDidx
}

func (s *Scheduler) alertRecoveryCheck(store ds.Config, rec bkp.CheckRecord) {
	alertKey := rec.BackupType + "/" + rec.BackupID + "/" + rec.BackupTime + "|" + string(rec.Outcome)
	memKey := cleanupKey(store) + "\x00" + alertKey

	s.mu.Lock()
	already := s.recoveryAlerted[memKey]
	s.mu.Unlock()
	if already {
		return
	}
	if bkp.RecoveryAlertSent(store.Path, alertKey) {
		s.mu.Lock()
		s.recoveryAlerted[memKey] = true
		s.mu.Unlock()
		return
	}

	subject := fmt.Sprintf("Test restore failed: %s/%s", rec.BackupType, rec.BackupID)
	verb := "failed"
	if rec.Outcome == bkp.CheckOutcomeLeftOff {
		subject = fmt.Sprintf("Test restore incomplete: %s/%s", rec.BackupType, rec.BackupID)
		verb = "finished with something left off"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Datastore %q test restore of %s/%s (backup %s) %s",
		store.Name, rec.BackupType, rec.BackupID, rec.BackupTime, verb)
	if rec.Summary != "" {
		fmt.Fprintf(&b, ": %s", rec.Summary)
	}
	b.WriteString(".")
	if len(rec.FailedPaths) > 0 {
		shown := len(rec.FailedPaths)
		if shown > recoveryCheckAlertMaxPaths {
			shown = recoveryCheckAlertMaxPaths
		}
		b.WriteString("\n\nFailed paths:")
		for _, p := range rec.FailedPaths[:shown] {
			b.WriteString("\n- ")
			b.WriteString(p)
		}
		totalFailed := rec.FailedCount
		if int64(len(rec.FailedPaths)) > totalFailed {
			totalFailed = int64(len(rec.FailedPaths))
		}
		if totalFailed > int64(shown) {
			fmt.Fprintf(&b, "\n... and %d more", totalFailed-int64(shown))
		}
	}

	if s.alert(subject, b.String()) {
		s.mu.Lock()
		s.recoveryAlerted[memKey] = true
		s.mu.Unlock()
		if err := bkp.RecordRecoveryAlert(store.Path, alertKey); err != nil {
			log.Printf("[scheduler] %s: could not record recovery alert state: %v", store.Name, err)
		}
	}
}

// latestFinishedSnapshots finds the newest finished, non-uploading snapshot for
// each backup group in storePath, sorted by type/id.
func latestFinishedSnapshots(storePath string, active bkp.ActiveSessions) []recoveryTarget {
	var out []recoveryTarget
	for _, typeName := range []string{"vm", "ct", "host"} {
		typePath := filepath.Join(storePath, typeName)
		idEntries, err := os.ReadDir(typePath)
		if err != nil {
			continue
		}
		for _, idEntry := range idEntries {
			if !idEntry.IsDir() || strings.HasPrefix(idEntry.Name(), ".") {
				continue
			}
			groupPath := filepath.Join(typePath, idEntry.Name())
			snapEntries, err := os.ReadDir(groupPath)
			if err != nil {
				continue
			}
			var best *recoveryTarget
			var bestTime time.Time
			var hasBestTime bool
			for _, snapEntry := range snapEntries {
				if !snapEntry.IsDir() || strings.HasPrefix(snapEntry.Name(), ".") {
					continue
				}
				ts := snapEntry.Name()
				snapDir := filepath.Join(groupPath, ts)
				if isUploadingDir(snapDir, active) {
					continue
				}
				fi, serr := os.Stat(filepath.Join(snapDir, "index.json"))
				if serr != nil || fi.IsDir() {
					continue
				}
				parsed, perr := time.Parse(time.RFC3339, ts)
				if best == nil || newerSnapshot(ts, parsed, perr == nil, best.backupTime, bestTime, hasBestTime) {
					best = &recoveryTarget{
						backupType: typeName,
						backupID:   idEntry.Name(),
						backupTime: ts,
						snapDir:    snapDir,
					}
					bestTime = parsed
					hasBestTime = perr == nil
				}
			}
			if best != nil {
				out = append(out, *best)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].backupType != out[j].backupType {
			return out[i].backupType < out[j].backupType
		}
		return out[i].backupID < out[j].backupID
	})
	return out
}

func newerSnapshot(name string, t time.Time, hasT bool, prevName string, prevT time.Time, hasPrevT bool) bool {
	if hasT && hasPrevT {
		if !t.Equal(prevT) {
			return t.After(prevT)
		}
	}
	return name > prevName
}

func isUploadingDir(dir string, active bkp.ActiveSessions) bool {
	if active == nil {
		return false
	}
	cleanDir := canonicalDir(dir)
	for _, d := range active.ActiveSnapDirs() {
		if canonicalDir(d) == cleanDir {
			return true
		}
	}
	return false
}

func canonicalDir(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	dir = filepath.Clean(dir)
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return real
	}
	return dir
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
