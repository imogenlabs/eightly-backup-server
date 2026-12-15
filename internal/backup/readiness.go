package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// ReadinessWindow is how recent a passing recovery check must be for a machine
// to be considered ready.
const ReadinessWindow = 7 * 24 * time.Hour

// ReadinessAnswer is the top-level yes/no answer for a datastore.
type ReadinessAnswer string

const (
	ReadinessAnswerYes ReadinessAnswer = "yes"
	ReadinessAnswerNo  ReadinessAnswer = "no"
)

// MachineReadinessState classifies a machine's recovery readiness.
type MachineReadinessState string

const (
	MachineStateReady       MachineReadinessState = "ready"
	MachineStateStorageOnly MachineReadinessState = "storage_only"
	MachineStateFailed      MachineReadinessState = "failed"
	MachineStateStale       MachineReadinessState = "stale"
	MachineStateUnchecked   MachineReadinessState = "unchecked"
)

// ReadinessBackup summarizes a machine's newest completed backup.
type ReadinessBackup struct {
	BackupTime string    `json:"backup_time"`
	Time       time.Time `json:"time"`
	SizeBytes  int64     `json:"size_bytes"`
}

// ReadinessStorageCheck summarizes a machine's newest storage check.
type ReadinessStorageCheck struct {
	BackupTime string       `json:"backup_time"`
	ReceivedAt time.Time    `json:"received_at"`
	Outcome    CheckOutcome `json:"outcome"`
	Summary    string       `json:"summary,omitempty"`
}

// ReadinessRecoveryCheck summarizes a machine's newest recovery check.
type ReadinessRecoveryCheck struct {
	BackupTime   string       `json:"backup_time"`
	ReceivedAt   time.Time    `json:"received_at"`
	Outcome      CheckOutcome `json:"outcome"`
	Reporter     string       `json:"reporter"`
	Sample       bool         `json:"sample"`
	FilesChecked int64        `json:"files_checked"`
	FilesTotal   int64        `json:"files_total"`
	BytesChecked int64        `json:"bytes_checked"`
	DurationMS   int64        `json:"duration_ms"`
	FailedPaths  []string     `json:"failed_paths,omitempty"`
	FailedCount  int64        `json:"failed_count"`
	LeftOffCount int64        `json:"left_off_count"`
	Summary      string       `json:"summary,omitempty"`
}

// MachineReadiness is the readiness status of one machine (backup group).
type MachineReadiness struct {
	BackupType              string                  `json:"backup_type"`
	BackupID                string                  `json:"backup_id"`
	NewestBackup            ReadinessBackup         `json:"newest_backup"`
	NewestStorageCheck      *ReadinessStorageCheck  `json:"newest_storage_check,omitempty"`
	NewestRecoveryCheck     *ReadinessRecoveryCheck `json:"newest_recovery_check,omitempty"`
	Green                   bool                    `json:"green"`
	SampleChecked           bool                    `json:"sample_checked"`
	Sealed                  bool                    `json:"sealed"`
	State                   MachineReadinessState   `json:"state"`
	Reason                  string                  `json:"reason,omitempty"`
	EstimatedRestoreSeconds *int64                  `json:"estimated_restore_seconds,omitempty"`
}

// ReadinessReport answers whether a datastore's backups are ready to restore.
type ReadinessReport struct {
	Datastore              string             `json:"datastore,omitempty"`
	Answer                 ReadinessAnswer    `json:"answer"`
	Line                   string             `json:"line"`
	SampleCheckedCount     int                `json:"sample_checked_count"`
	RecoveryKeyConfirmedAt *time.Time         `json:"recovery_key_confirmed_at,omitempty"`
	Machines               []MachineReadiness `json:"machines"`
}

type readinessSnapshot struct {
	backupTime string
	at         time.Time
	dir        string
	pathFormat int
	damaged    bool // its index.json does not parse
}

type readinessGroup struct {
	backupType string
	backupID   string
	snapshots  []readinessSnapshot
}

// Readiness computes the datastore-wide readiness answer and per-machine rows
// from the finished backups on disk and their recorded storage and recovery
// checks using the default ReadinessWindow. Freshness is always evaluated
// against received_at and now, never against an agent's claimed_at.
func Readiness(storeRoot string, now time.Time) (*ReadinessReport, error) {
	return ReadinessWithin(storeRoot, now, ReadinessWindow)
}

// ReadinessWithin computes the datastore-wide readiness answer and per-machine
// rows using window as the maximum age of a passing recovery check.
func ReadinessWithin(storeRoot string, now time.Time, window time.Duration) (*ReadinessReport, error) {
	if window <= 0 {
		window = ReadinessWindow
	}
	groups, err := scanReadinessGroups(storeRoot)
	if err != nil {
		return nil, err
	}
	records, err := ListAllChecks(storeRoot)
	if err != nil {
		return nil, err
	}

	var confirmedAt *time.Time
	if st, serr := LoadState(storeRoot); serr == nil && st.RecoveryKeyConfirmedAt != nil {
		t := st.RecoveryKeyConfirmedAt.UTC()
		confirmedAt = &t
	}

	groupRecords := make(map[string][]CheckRecord)
	snapStorageRecords := make(map[string][]CheckRecord)
	for _, rec := range records {
		gKey := rec.BackupType + "/" + rec.BackupID
		groupRecords[gKey] = append(groupRecords[gKey], rec)
		if rec.Kind == CheckKindStorage {
			sKey := gKey + "/" + rec.BackupTime
			snapStorageRecords[sKey] = append(snapStorageRecords[sKey], rec)
		}
	}

	machines := make([]MachineReadiness, 0, len(groups))
	for _, g := range groups {
		gKey := g.backupType + "/" + g.backupID
		m := evaluateMachineReadiness(g, groupRecords[gKey], snapStorageRecords, now, window)
		machines = append(machines, m)
	}

	report := &ReadinessReport{
		RecoveryKeyConfirmedAt: confirmedAt,
		Machines:               machines,
	}
	report.Answer, report.Line, report.SampleCheckedCount = buildReadinessAnswer(machines, readinessWindowDays(window))
	return report, nil
}

func readinessWindowDays(window time.Duration) int {
	days := int(window / (24 * time.Hour))
	if days < 1 {
		days = 1
	}
	return days
}

func scanReadinessGroups(storeRoot string) ([]readinessGroup, error) {
	if _, err := os.Stat(storeRoot); err != nil {
		return nil, err
	}

	var groups []readinessGroup
	for _, typeName := range []string{"vm", "ct", "host"} {
		typePath := filepath.Join(storeRoot, typeName)
		idEntries, err := os.ReadDir(typePath)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read backup type %s: %w", typeName, err)
		}
		for _, idEntry := range idEntries {
			if !idEntry.IsDir() {
				continue
			}
			groupPath := filepath.Join(typePath, idEntry.Name())
			snaps, err := scanGroupSnapshots(groupPath)
			if err != nil {
				return nil, fmt.Errorf("read backup group %s/%s: %w", typeName, idEntry.Name(), err)
			}
			if len(snaps) == 0 {
				continue
			}
			groups = append(groups, readinessGroup{
				backupType: typeName,
				backupID:   idEntry.Name(),
				snapshots:  snaps,
			})
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].backupID != groups[j].backupID {
			return groups[i].backupID < groups[j].backupID
		}
		return groups[i].backupType < groups[j].backupType
	})
	return groups, nil
}

func scanGroupSnapshots(groupPath string) ([]readinessSnapshot, error) {
	entries, err := os.ReadDir(groupPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var snaps []readinessSnapshot
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		snapDir := filepath.Join(groupPath, e.Name())
		manifestPath := filepath.Join(snapDir, "index.json")
		m, _, err := chunkfmt.StreamManifest(snapDir, nil)
		pathFormat, damaged := 0, false
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// No index.json. A folder written to within the time an upload may
				// take is an upload in progress; an older one is a backup that lost
				// its manifest and cannot be restored, so it still counts.
				if time.Since(newestFileMtime(snapDir)) <= abandonedAfter {
					continue
				}
				m, damaged = nil, true
			} else if _, serr := os.Stat(manifestPath); serr != nil && !errors.Is(serr, fs.ErrNotExist) {
				return nil, serr
			} else {
				// A published backup whose manifest is damaged is still a backup: it
				// stays in the list, so it needs its own passing check like any other.
				m, damaged = nil, true
			}
		} else {
			pathFormat = m.PathFormat
		}
		snapTime := parseSnapshotTime(e.Name(), m, manifestPath)
		snaps = append(snaps, readinessSnapshot{
			backupTime: e.Name(),
			at:         snapTime,
			dir:        snapDir,
			pathFormat: pathFormat,
			damaged:    damaged,
		})
	}
	// Newest first.
	sort.Slice(snaps, func(i, j int) bool {
		if !snaps[i].at.Equal(snaps[j].at) {
			return snaps[i].at.After(snaps[j].at)
		}
		return snaps[i].backupTime > snaps[j].backupTime
	})
	return snaps, nil
}

func parseSnapshotTime(dirName string, m *chunkfmt.Manifest, manifestPath string) time.Time {
	if t, err := time.Parse(time.RFC3339, dirName); err == nil {
		return t.UTC()
	}
	if m != nil && !m.BackupTime.IsZero() {
		return m.BackupTime.UTC()
	}
	if info, err := os.Stat(manifestPath); err == nil {
		return info.ModTime().UTC()
	}
	return time.Time{}
}

func evaluateMachineReadiness(
	g readinessGroup,
	records []CheckRecord,
	snapStorage map[string][]CheckRecord,
	now time.Time,
	window time.Duration,
) MachineReadiness {
	newest := g.snapshots[0]
	sealed := chunkfmt.IsSealedPathFormat(newest.pathFormat)
	realSize := SnapshotDataSize(newest.dir)

	snapTimeByName := make(map[string]time.Time, len(g.snapshots))
	snapFormatByName := make(map[string]int, len(g.snapshots))
	for _, s := range g.snapshots {
		snapTimeByName[s.backupTime] = s.at
		snapFormatByName[s.backupTime] = s.pathFormat
	}

	var newestStorage *CheckRecord
	var newestRecovery *CheckRecord
	var decisiveStorage *CheckRecord
	var decisiveRecovery *CheckRecord
	var newestServerRecovery *CheckRecord
	var newestUnproven *CheckRecord // newest keyless agent pass
	snapDecisiveRecovery := make(map[string][]*CheckRecord)
	snapClearingRecovery := make(map[string][]*CheckRecord)

	// records are already sorted newest-first by ReceivedAt.
	for i := range records {
		rec := &records[i]
		if _, listed := snapTimeByName[rec.BackupTime]; !listed {
			// A check of a backup that is not in the list just read (published
			// since, or without a manifest) cannot decide this answer.
			continue
		}
		switch rec.Kind {
		case CheckKindStorage:
			if newestStorage == nil {
				newestStorage = rec
			}
			if decisiveStorage == nil && rec.Outcome != CheckOutcomeCouldNotCheck {
				decisiveStorage = rec
			}
		case CheckKindRecovery:
			// Once a machine is sealed, a passing recovery check on an older
			// unsealed snapshot or from the server cannot verify the sealing
			// key. A decisive full recovery pass on an older unsealed snapshot
			// still clears earlier failures on that same unsealed snapshot so
			// switching to sealed backups does not resurrect them.
			if sealed && rec.Outcome == CheckOutcomeAllCameBack &&
				(!chunkfmt.IsSealedPathFormat(snapFormatByName[rec.BackupTime]) || rec.Reporter == "server") {
				if !chunkfmt.IsSealedPathFormat(snapFormatByName[rec.BackupTime]) && isDecisiveFullRecoveryPass(rec) {
					snapClearingRecovery[rec.BackupTime] = append(snapClearingRecovery[rec.BackupTime], rec)
				}
				continue
			}
			// Skip an earlier failure on an older unsealed snapshot that was
			// already cleared by a later decisive full recovery pass on that
			// same snapshot (records are sorted newest-first).
			if sealed && !chunkfmt.IsSealedPathFormat(snapFormatByName[rec.BackupTime]) &&
				(rec.Outcome == CheckOutcomeFailed || rec.Outcome == CheckOutcomeLeftOff) &&
				storageFailureClearedByRecovery(rec, snapClearingRecovery[rec.BackupTime]) {
				continue
			}
			if newestRecovery == nil {
				newestRecovery = rec
			}
			if unprovenAgentPass(rec) {
				if newestUnproven == nil {
					newestUnproven = rec
				}
			} else if rec.Outcome != CheckOutcomeCouldNotCheck {
				if decisiveRecovery == nil {
					decisiveRecovery = rec
				}
				snapDecisiveRecovery[rec.BackupTime] = append(snapDecisiveRecovery[rec.BackupTime], rec)
				if isDecisiveFullRecoveryPass(rec) {
					snapClearingRecovery[rec.BackupTime] = append(snapClearingRecovery[rec.BackupTime], rec)
				}
			}
			if newestServerRecovery == nil && rec.Reporter == "server" && rec.BytesChecked > 0 && rec.DurationMS > 0 {
				newestServerRecovery = rec
			}
		}
	}

	row := MachineReadiness{
		BackupType: g.backupType,
		BackupID:   g.backupID,
		NewestBackup: ReadinessBackup{
			BackupTime: newest.backupTime,
			Time:       newest.at,
			SizeBytes:  realSize,
		},
		Sealed: sealed,
	}

	if newestStorage != nil {
		row.NewestStorageCheck = &ReadinessStorageCheck{
			BackupTime: newestStorage.BackupTime,
			ReceivedAt: newestStorage.ReceivedAt,
			Outcome:    newestStorage.Outcome,
			Summary:    newestStorage.Summary,
		}
	}

	reportedRecovery := newestRecovery
	if reportedRecovery != nil && reportedRecovery.Outcome == CheckOutcomeCouldNotCheck {
		// Show the record that decided the machine's state, not a server
		// could_not_check written on top of it.
		if decisiveRecovery != nil {
			reportedRecovery = decisiveRecovery
		} else if newestUnproven != nil {
			reportedRecovery = newestUnproven
		}
	}
	if reportedRecovery != nil {
		recView := &ReadinessRecoveryCheck{
			BackupTime:   reportedRecovery.BackupTime,
			ReceivedAt:   reportedRecovery.ReceivedAt,
			Outcome:      reportedRecovery.Outcome,
			Reporter:     reportedRecovery.Reporter,
			Sample:       reportedRecovery.Sample,
			FilesChecked: reportedRecovery.FilesChecked,
			FilesTotal:   reportedRecovery.FilesTotal,
			BytesChecked: reportedRecovery.BytesChecked,
			DurationMS:   reportedRecovery.DurationMS,
			FailedCount:  reportedRecovery.FailedCount,
			LeftOffCount: reportedRecovery.LeftOffCount,
			Summary:      reportedRecovery.Summary,
		}
		// Never expose filenames for sealed backups.
		if !sealed && len(reportedRecovery.FailedPaths) > 0 {
			recView.FailedPaths = append([]string(nil), reportedRecovery.FailedPaths...)
		}
		row.NewestRecoveryCheck = recView
	}

	if newestServerRecovery != nil && realSize > 0 {
		est := estimateRestoreSeconds(realSize, newestServerRecovery.BytesChecked, newestServerRecovery.DurationMS)
		if est > 0 {
			row.EstimatedRestoreSeconds = &est
		}
	}

	evaluateMachineState(&row, g, snapTimeByName, snapStorage, snapDecisiveRecovery, snapClearingRecovery, newestStorage, newestRecovery, decisiveStorage, decisiveRecovery, newestUnproven, now, window)
	return row
}

func estimateRestoreSeconds(realSize, bytesChecked, durationMS int64) int64 {
	if realSize <= 0 || bytesChecked <= 0 || durationMS <= 0 {
		return 0
	}
	bytesPerSec := float64(bytesChecked) / (float64(durationMS) / 1000.0)
	if bytesPerSec <= 0 {
		return 0
	}
	secs := int64(math.Round(float64(realSize) / bytesPerSec))
	if secs < 1 {
		secs = 1
	}
	return secs
}

func evaluateMachineState(
	row *MachineReadiness,
	g readinessGroup,
	snapTimeByName map[string]time.Time,
	snapStorage map[string][]CheckRecord,
	snapDecisiveRecovery map[string][]*CheckRecord,
	snapClearingRecovery map[string][]*CheckRecord,
	newestStorage, newestRecovery, decisiveStorage, decisiveRecovery, newestUnproven *CheckRecord,
	now time.Time,
	window time.Duration,
) {
	id := g.backupID
	gKey := g.backupType + "/" + g.backupID
	windowDays := readinessWindowDays(window)

	// 0. A backup whose index.json no longer parses cannot be restored: if it
	//    is the newest, the one the recovery check ran on, or newer than that
	//    one, the machine is not ready, whatever an earlier check found.
	for _, sn := range g.snapshots {
		if !sn.damaged {
			continue
		}
		decides := sn.backupTime == g.snapshots[0].backupTime
		if decisiveRecovery != nil {
			if recAt, ok := snapTimeByName[decisiveRecovery.BackupTime]; ok && !sn.at.Before(recAt) {
				decides = true
			}
		}
		if decides {
			row.Green = false
			row.State = MachineStateFailed
			row.Reason = fmt.Sprintf("%s: backup %s cannot be read (its index.json is damaged)", id, sn.backupTime)
			return
		}
	}

	// 1. A decisive recovery check that did not come back completely is a failure.
	if decisiveRecovery != nil && decisiveRecovery.Outcome != CheckOutcomeAllCameBack {
		row.Green = false
		row.State = MachineStateFailed
		if decisiveRecovery.Outcome == CheckOutcomeLeftOff {
			row.Reason = fmt.Sprintf("%s: the last test restore left files off", id)
		} else {
			row.Reason = fmt.Sprintf("%s: the last test restore failed", id)
		}
		return
	}

	// 2. No decisive recovery check at all (none yet, or only could_not_check).
	if decisiveRecovery == nil {
		row.Green = false
		if decisiveStorage != nil && decisiveStorage.Outcome != CheckOutcomeAllCameBack &&
			!storageFailureClearedByRecovery(decisiveStorage, snapClearingRecovery[decisiveStorage.BackupTime]) {
			row.State = MachineStateFailed
			row.Reason = fmt.Sprintf("%s: the last storage check failed", id)
			return
		}
		if row.Sealed && newestUnproven == nil {
			row.State = MachineStateStorageOnly
			if decisiveStorage != nil && decisiveStorage.Outcome == CheckOutcomeAllCameBack {
				row.Reason = fmt.Sprintf("%s: storage checked; recovery not yet checked", id)
			} else {
				row.Reason = fmt.Sprintf("%s: recovery not yet checked", id)
			}
			return
		}
		if newestUnproven != nil {
			// Only keyless agent passes: they say how recent the last check
			// was, but cannot make the machine ready.
			if now.Sub(newestUnproven.ReceivedAt) > window {
				row.State = MachineStateStale
				row.Reason = fmt.Sprintf("%s: no test restore in the last %d days", id, windowDays)
				return
			}
			row.State = MachineStateUnchecked
			if row.Sealed {
				row.Reason = fmt.Sprintf("%s: the last test restore ran without the recovery key; run ebs-agent check with the sealing password or -seal-recovery-key", id)
			} else {
				row.Reason = fmt.Sprintf("%s: the last test restore ran without the recovery key; run ebs-agent check with -keyfile", id)
			}
			return
		}
		if newestRecovery != nil && newestRecovery.Outcome == CheckOutcomeCouldNotCheck {
			row.State = MachineStateUnchecked
			row.Reason = fmt.Sprintf("%s: last test restore could not be completed", id)
			return
		}
		if decisiveStorage != nil && decisiveStorage.Outcome == CheckOutcomeAllCameBack {
			row.State = MachineStateStorageOnly
			row.Reason = fmt.Sprintf("%s: storage checked; recovery not yet checked", id)
			return
		}
		row.State = MachineStateUnchecked
		row.Reason = fmt.Sprintf("%s: no test restore in the last %d days", id, windowDays)
		return
	}

	recBackupAt, ok := snapTimeByName[decisiveRecovery.BackupTime]
	if !ok {
		recBackupAt, _ = time.Parse(time.RFC3339, decisiveRecovery.BackupTime)
	}

	// 2b. An older passing recovery check must not hide a newer backup with a
	//     standing failure or left-off, and a sample pass on a backup does not
	//     clear an earlier failure or left-off on that same backup. A standing
	//     failure on a backup does not block when a newer backup has a decisive
	//     pass (full or sample, never a keyless agent pass) and no standing
	//     failure of its own.
	var newestCleanPassAt time.Time
	hasCleanPass := false
	for _, snap := range g.snapshots {
		if snap.at.Before(recBackupAt) {
			continue
		}
		recs := snapDecisiveRecovery[snap.backupTime]
		rec := standingRecoveryFailure(recs)
		if rec == nil {
			if hasDecisiveRecoveryPass(recs) && (!hasCleanPass || snap.at.After(newestCleanPassAt)) {
				newestCleanPassAt = snap.at
				hasCleanPass = true
			}
			continue
		}
		if hasCleanPass && newestCleanPassAt.After(snap.at) {
			continue
		}
		row.Green = false
		row.State = MachineStateFailed
		if rec.Outcome == CheckOutcomeLeftOff {
			row.Reason = fmt.Sprintf("%s: the test restore of backup %s left files off", id, snap.backupTime)
		} else {
			row.Reason = fmt.Sprintf("%s: the test restore of backup %s failed", id, snap.backupTime)
		}
		return
	}

	// 3. We have a decisive passing recovery check. Verify freshness by received_at
	//    (never claimed_at).
	if now.Sub(decisiveRecovery.ReceivedAt) > window {
		row.Green = false
		if decisiveStorage != nil && decisiveStorage.Outcome != CheckOutcomeAllCameBack &&
			!storageFailureClearedByRecovery(decisiveStorage, snapClearingRecovery[decisiveStorage.BackupTime]) {
			row.State = MachineStateFailed
			row.Reason = fmt.Sprintf("%s: the last storage check failed", id)
			return
		}
		row.State = MachineStateStale
		row.Reason = fmt.Sprintf("%s: no test restore in the last %d days", id, windowDays)
		return
	}

	// 4. Every backup made after the backup that recovery check ran against must
	//    have a decisive passing storage check.

	// A failed storage check of the recovery-checked backup itself means that
	// backup is damaged, unless cleared by a newer decisive full recovery pass
	// on that same backup (matching standingDroppedStorageIndex).
	recSnapRecs := snapClearingRecovery[decisiveRecovery.BackupTime]
	for i := range snapStorage[gKey+"/"+decisiveRecovery.BackupTime] {
		sr := &snapStorage[gKey+"/"+decisiveRecovery.BackupTime][i]
		if sr.Outcome == CheckOutcomeCouldNotCheck {
			continue
		}
		if sr.Outcome == CheckOutcomeAllCameBack {
			break // the newest decisive storage check passed
		}
		if storageFailureClearedByRecovery(sr, recSnapRecs) {
			continue
		}
		row.Green = false
		row.State = MachineStateFailed
		row.Reason = fmt.Sprintf("%s: the tested backup has since failed its storage check", id)
		return
	}

	missingStorage := false
	for _, snap := range g.snapshots {
		if !snap.at.After(recBackupAt) {
			continue
		}
		sRecs := snapStorage[gKey+"/"+snap.backupTime]
		var snapDecisive *CheckRecord
		for i := range sRecs {
			if sRecs[i].Outcome != CheckOutcomeCouldNotCheck {
				snapDecisive = &sRecs[i]
				break
			}
		}
		if snapDecisive == nil {
			missingStorage = true
			continue
		}
		if snapDecisive.Outcome != CheckOutcomeAllCameBack {
			row.Green = false
			row.State = MachineStateFailed
			row.Reason = fmt.Sprintf("%s: a newer backup failed its storage check", id)
			return
		}
	}
	if missingStorage {
		row.Green = false
		row.State = MachineStateStale
		row.Reason = fmt.Sprintf("%s: a newer backup has not had a storage check yet", id)
		return
	}

	// Both conditions are met: green.
	row.Green = true
	row.SampleChecked = decisiveRecovery.Sample
	row.State = MachineStateReady
}

// standingRecoveryFailure walks a backup's decisive recovery records
// newest-first and returns the newest failure or left-off that has not been
// cleared by a later full pass (Sample == false) of that same backup.
// A sample pass only reads part of the backup, so it never clears an earlier
// failure on the same backup.
func standingRecoveryFailure(recs []*CheckRecord) *CheckRecord {
	for _, rec := range recs {
		if rec.Outcome == CheckOutcomeAllCameBack {
			if !rec.Sample {
				return nil
			}
			continue
		}
		return rec
	}
	return nil
}

// storageFailureClearedByRecovery reports whether a storage failure sr on a
// backup has been cleared by a decisive full recovery pass on that same backup
// that is at least as new as sr, matching standingDroppedStorageIndex.
func storageFailureClearedByRecovery(sr *CheckRecord, recs []*CheckRecord) bool {
	for _, r := range recs {
		if isDecisiveFullRecoveryPass(r) && !sr.ReceivedAt.After(r.ReceivedAt) {
			return true
		}
	}
	return false
}

// hasDecisiveRecoveryPass reports whether a backup's decisive recovery records
// include at least one passing check (full or sample; keyless agent passes and
// could_not_check are excluded before calling).
func hasDecisiveRecoveryPass(recs []*CheckRecord) bool {
	for _, rec := range recs {
		if rec.Outcome == CheckOutcomeAllCameBack {
			return true
		}
	}
	return false
}

// unprovenAgentPass reports an agent's passing recovery check made with no key.
// Without a key the agent could not check the backup's signed record, so a
// changed record could have passed. It counts for how recent the last check
// is, but never makes a machine ready. A failure counts whatever key was used.
func unprovenAgentPass(rec *CheckRecord) bool {
	return rec.Reporter != "server" && rec.KeyUsed == "" && rec.Outcome == CheckOutcomeAllCameBack
}

func buildReadinessAnswer(machines []MachineReadiness, windowDays int) (ReadinessAnswer, string, int) {
	if len(machines) == 0 {
		return ReadinessAnswerNo, "No backups in this datastore yet", 0
	}

	sampleCount := 0
	var firstFailure string
	var firstOther string
	for _, m := range machines {
		if m.Green {
			if m.SampleChecked {
				sampleCount++
			}
			continue
		}
		if m.State == MachineStateFailed && firstFailure == "" {
			firstFailure = m.Reason
		} else if firstOther == "" {
			firstOther = m.Reason
		}
	}

	if firstFailure != "" {
		return ReadinessAnswerNo, firstFailure, sampleCount
	}
	if firstOther != "" {
		return ReadinessAnswerNo, firstOther, sampleCount
	}

	line := "Yes: every machine's backups came back in a test this week"
	if windowDays != 7 {
		line = fmt.Sprintf("Yes: every machine's backups came back in a test in the last %d days", windowDays)
	}
	if sampleCount == 1 {
		line += ". 1 was checked by sample, not every file."
	} else if sampleCount > 1 {
		line = fmt.Sprintf("%s. %d were checked by sample, not every file.", line, sampleCount)
	}
	return ReadinessAnswerYes, line, sampleCount
}
