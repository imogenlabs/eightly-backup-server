package backup

import (
	"crypto/rand"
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
)

type RetentionPolicy struct {
	KeepLast    int `json:"keep_last"`
	KeepHourly  int `json:"keep_hourly"`
	KeepDaily   int `json:"keep_daily"`
	KeepWeekly  int `json:"keep_weekly"`
	KeepMonthly int `json:"keep_monthly"`
	KeepYearly  int `json:"keep_yearly"`
}

type PruneResult struct {
	Kept             int      `json:"kept"`
	Removed          int      `json:"removed"`
	RemovedSnapshots []string `json:"removed_snapshots"`
	KeptSnapshots    []string `json:"kept_snapshots"`
	DryRun           bool     `json:"dry_run"`
	// RemovedAbandoned lists unfinished upload folders (no index.json, no live
	// session, untouched for abandonedAfter) that prune deleted, so the UI and
	// log can say "removed N abandoned uploads" (EBS-201).
	RemovedAbandoned []string `json:"removed_abandoned,omitempty"`
	// YoungUnfinished counts unfinished upload folders left alone because they
	// are not yet abandonedAfter old: a later prune still has them to remove.
	YoungUnfinished int `json:"-"`
	// Errors lists every snapshot retention marked expired and the server could
	// not delete. Such a snapshot is neither removed nor "kept": it is a failure
	// the caller has to hear about (EOS-2704).
	Errors []PruneError `json:"errors,omitempty"`
}

// PruneError names a snapshot that could not be deleted and why.
type PruneError struct {
	Snapshot string `json:"snapshot"`
	Reason   string `json:"reason"`
}

// PruneFailedError is returned beside a partial result when any delete was
// refused.
type PruneFailedError struct {
	Group  string
	Errors []PruneError
}

func (e *PruneFailedError) Error() string {
	parts := make([]string, 0, len(e.Errors))
	for _, pe := range e.Errors {
		parts = append(parts, pe.Snapshot+": "+pe.Reason)
	}
	return fmt.Sprintf("could not delete %d expired snapshot(s) of %s: %s", len(e.Errors), e.Group, strings.Join(parts, "; "))
}

// deleteReason gives the operating-system reason without the datastore path.
func deleteReason(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// abandonedAfter is how long an unfinished folder with no owning session must
// sit untouched before prune treats it as a crash leftover. Sessions do not
// survive a restart, so without this such folders would stay forever and their
// index files would keep pinning chunks through GC.
const abandonedAfter = 24 * time.Hour

// pruneNow is the clock for the abandoned-upload check; tests replace it.
var pruneNow = time.Now

// newestMtime returns the latest modification time of dir and everything in it.
func newestMtime(dir string) time.Time {
	var newest time.Time
	filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	return newest
}

type snapshotEntry struct {
	dir  string
	time time.Time
	keep bool
}

// RunPrune applies a retention policy with no active-session coordination. Safe
// only when no backup can be in flight (tests / offline tooling). Live server
// paths must use RunPruneSafe so an in-flight backup's snapshot directory is
// never removed out from under it (EBS-107).
// removingDir holds backups being deleted. A backup is first moved here in one
// rename, so to verify and everything else reading the backup folders it
// disappears all at once, never as a folder that has lost its index.json but
// still has its indexes. GC does not read it.
const removingDir = ".ebs-removing"

// removeSnapshot deletes a backup folder: one rename out of the backup tree,
// then the delete. If the rename cannot be made (another file system), the
// folder is deleted where it is. moved reports that the backup is out of the
// backup tree; err that its files could not all be deleted, so their space is
// not yet free.
func removeSnapshot(datastorePath, dir string) (moved bool, err error) {
	trash := filepath.Join(datastorePath, removingDir)
	if err := os.MkdirAll(trash, 0o700); err == nil {
		var b [6]byte
		rand.Read(b[:])
		target := filepath.Join(trash, filepath.Base(dir)+"-"+hex.EncodeToString(b[:]))
		if err := os.Rename(dir, target); err == nil {
			if rerr := os.RemoveAll(target); rerr != nil {
				return true, fmt.Errorf("removed from the backups, but its files in %s could not be deleted: %w", removingDir, rerr)
			}
			return true, nil
		}
	}
	return false, os.RemoveAll(dir)
}

// RemoveSnapshot deletes a backup folder in one step, as prune does: it is
// moved out of the backup tree, then deleted.
func RemoveSnapshot(datastorePath, dir string) error {
	MarkChanged(datastorePath)
	moved, err := removeSnapshot(datastorePath, dir)
	if moved || err == nil {
		if ferr := forgetSnapshots(datastorePath, dir); ferr != nil && err == nil {
			err = ferr
		}
	}
	return err
}

// clearRemoving deletes what an earlier prune could not finish deleting, and
// reports what still cannot be.
func clearRemoving(datastorePath string) []PruneError {
	trash := filepath.Join(datastorePath, removingDir)
	entries, err := os.ReadDir(trash)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		// Leftovers may be in there; not being able to look is a failure too.
		return []PruneError{{Snapshot: removingDir, Reason: deleteReason(err)}}
	}
	var failed []PruneError
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(trash, e.Name())); err != nil {
			log.Printf("[prune] could not finish deleting %s: %v", e.Name(), err)
			failed = append(failed, PruneError{Snapshot: removingDir + "/" + e.Name(), Reason: deleteReason(err)})
		}
	}
	return failed
}

func RunPrune(datastorePath, backupType, backupID string, policy RetentionPolicy, dryRun bool) (*PruneResult, error) {
	return RunPruneSafe(datastorePath, backupType, backupID, policy, dryRun, nil)
}

// RunPruneSafe applies a retention policy to one backup group, skipping any
// snapshot directory that belongs to an active upload session (EBS-107). An
// in-flight snapshot's timestamp directory already exists on disk but has no
// manifest yet, so a retention sweep that runs mid-backup would RemoveAll it and
// destroy the upload in progress. active (may be nil) supplies the set of live
// snapshot directories to force-keep.
//
// It removes nothing while backups are missing that the server did not remove
// (EBS-220): it returns *CollectionPaused.
func RunPruneSafe(datastorePath, backupType, backupID string, policy RetentionPolicy, dryRun bool, active ActiveSessions) (*PruneResult, error) {
	if !dryRun {
		if err := CheckBeforeCleanup(datastorePath, active); err != nil {
			return nil, err
		}
	}
	return pruneAndMark(datastorePath, backupType, backupID, policy, dryRun, active)
}

// RunPruneAfterCheck is RunPruneSafe for a caller that has just made
// CheckBeforeCleanup itself, under the store lock, and must act between the
// check and the prune (the prune button saves the box's retention there).
func RunPruneAfterCheck(datastorePath, backupType, backupID string, policy RetentionPolicy, dryRun bool, active ActiveSessions) (*PruneResult, error) {
	return pruneAndMark(datastorePath, backupType, backupID, policy, dryRun, active)
}

// pruneAndMark is RunPruneSafe without the check for vanished backups, for a
// caller that has just made it.
func pruneAndMark(datastorePath, backupType, backupID string, policy RetentionPolicy, dryRun bool, active ActiveSessions) (*PruneResult, error) {
	res, err := pruneGroup(datastorePath, backupType, backupID, policy, dryRun, active)
	if res != nil && !dryRun && (res.Removed > 0 || len(res.RemovedAbandoned) > 0) {
		// What it removed left chunks for the next cleanup to collect.
		MarkChanged(datastorePath)
	}
	return res, err
}

// pruneGroup is RunPruneSafe without the change mark, for the built-in cleanup,
// which collects what it prunes in the same pass.
func pruneGroup(datastorePath, backupType, backupID string, policy RetentionPolicy, dryRun bool, active ActiveSessions) (*PruneResult, error) {
	var leftover []PruneError
	if !dryRun {
		leftover = clearRemoving(datastorePath)
	}
	groupPath := filepath.Join(datastorePath, backupType, backupID)
	entries, err := os.ReadDir(groupPath)
	if err != nil {
		err = fmt.Errorf("read group dir %s: %w", groupPath, err)
		if len(leftover) > 0 {
			// What an earlier prune could not finish deleting is reported even
			// when this group cannot be read.
			return &PruneResult{DryRun: dryRun, Errors: leftover}, err
		}
		return nil, err
	}

	// Build the set of live snapshot directories (absolute, cleaned) so they can
	// never be selected for removal regardless of the retention math.
	activeDirs := map[string]struct{}{}
	if active != nil {
		for _, d := range active.ActiveSnapDirs() {
			if abs, aerr := filepath.Abs(d); aerr == nil {
				activeDirs[filepath.Clean(abs)] = struct{}{}
			} else {
				activeDirs[filepath.Clean(d)] = struct{}{}
			}
		}
	}
	isActive := func(dir string) bool {
		key := filepath.Clean(dir)
		if abs, aerr := filepath.Abs(dir); aerr == nil {
			key = filepath.Clean(abs)
		}
		_, ok := activeDirs[key]
		return ok
	}

	var snapshots []*snapshotEntry
	var unfinished []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		t, err := time.Parse("2006-01-02T15:04:05Z", e.Name())
		if err != nil {
			continue
		}
		// Only a finished backup (one with a manifest) counts toward retention.
		// A folder without index.json is an upload in flight or a leftover:
		// counting it would let it take a keep slot from a real backup, and
		// deleting it is not retention's job (EBS-201).
		if _, err := os.Stat(filepath.Join(groupPath, e.Name(), "index.json")); err != nil {
			unfinished = append(unfinished, e.Name())
			continue
		}
		snapshots = append(snapshots, &snapshotEntry{
			dir:  filepath.Join(groupPath, e.Name()),
			time: t,
		})
	}

	sort.Slice(snapshots, func(i, j int) bool {
		return snapshots[i].time.After(snapshots[j].time)
	})

	if allZero(policy) {
		for _, s := range snapshots {
			s.keep = true
		}
	} else {
		applyRetention(snapshots, policy)
	}

	result := &PruneResult{DryRun: dryRun, Errors: leftover}
	// Folders this call takes out of the backup tree, to come off the list of
	// known backups in one write.
	var removed []string
	defer func() {
		if ferr := forgetSnapshots(datastorePath, removed...); ferr != nil {
			log.Printf("[prune] could not update the list of backups: %v", ferr)
		}
	}()
	for _, s := range snapshots {
		ts := s.time.UTC().Format("2006-01-02T15:04:05Z")
		// An active upload's directory is force-kept even if retention would drop
		// it (EBS-107). Treated as kept so the result reflects reality.
		if isActive(s.dir) {
			result.Kept++
			result.KeptSnapshots = append(result.KeptSnapshots, ts)
			continue
		}
		if s.keep {
			result.Kept++
			result.KeptSnapshots = append(result.KeptSnapshots, ts)
			continue
		}
		if !dryRun {
			// Still there? A backup that has gone since the check (its disk
			// dropped out) is not one this prune removed: it stays on the list
			// of known backups, and the next cleanup pauses for it.
			if _, serr := os.Stat(filepath.Join(s.dir, "index.json")); serr != nil {
				result.Errors = append(result.Errors, PruneError{Snapshot: ts, Reason: "the backup was no longer there when it came to be removed"})
				continue
			}
			moved, err := removeSnapshot(datastorePath, s.dir)
			if err != nil {
				log.Printf("[prune] failed to remove %s/%s %s: %v", backupType, backupID, ts, err)
				result.Errors = append(result.Errors, PruneError{Snapshot: ts, Reason: deleteReason(err)})
				if !moved {
					continue
				}
			}
			removed = append(removed, s.dir)
		}
		result.Removed++
		result.RemovedSnapshots = append(result.RemovedSnapshots, ts)
	}

	// A folder that was once a published backup and has lost its index.json is
	// not an abandoned upload: its index.json may be on a disk that is absent,
	// and the index files still here are what keep its chunks (EBS-220).
	var listed map[string]bool
	if len(unfinished) > 0 {
		listed = listedSnapshots(datastorePath)
	}
	for _, name := range unfinished {
		dir := filepath.Join(groupPath, name)
		if isActive(dir) {
			continue
		}
		if key, ok := snapshotKey(datastorePath, dir); ok && listed[key] {
			continue
		}
		if pruneNow().Sub(newestMtime(dir)) <= abandonedAfter {
			result.YoungUnfinished++
			continue
		}
		if !dryRun {
			moved, err := removeSnapshot(datastorePath, dir)
			if err != nil {
				log.Printf("[prune] failed to remove abandoned upload %s/%s %s: %v", backupType, backupID, name, err)
				result.Errors = append(result.Errors, PruneError{Snapshot: name, Reason: deleteReason(err)})
				if !moved {
					continue
				}
			}
		}
		result.RemovedAbandoned = append(result.RemovedAbandoned, name)
	}

	verb := "pruned"
	if dryRun {
		verb = "preview"
	}
	log.Printf("[prune] %s %s/%s: kept %d, removed %d, failed %d, abandoned uploads removed %d", verb, backupType, backupID, result.Kept, result.Removed, len(result.Errors), len(result.RemovedAbandoned))
	if len(result.Errors) > 0 {
		return result, &PruneFailedError{Group: backupType + "/" + backupID, Errors: result.Errors}
	}
	return result, nil
}

func allZero(p RetentionPolicy) bool {
	return p.KeepLast == 0 && p.KeepHourly == 0 && p.KeepDaily == 0 &&
		p.KeepWeekly == 0 && p.KeepMonthly == 0 && p.KeepYearly == 0
}

func applyRetention(snapshots []*snapshotEntry, policy RetentionPolicy) {
	// keep_last: keep the N most recent
	if policy.KeepLast > 0 {
		count := 0
		for _, s := range snapshots {
			if s.keep {
				continue
			}
			if count < policy.KeepLast {
				s.keep = true
				count++
			}
		}
	}

	// keep_hourly: keep one per hour for the last N hours
	if policy.KeepHourly > 0 {
		applyBucket(snapshots, policy.KeepHourly, func(t time.Time) string {
			return t.Format("2006-01-02-15")
		})
	}

	// keep_daily: keep one per day for the last N days
	if policy.KeepDaily > 0 {
		applyBucket(snapshots, policy.KeepDaily, func(t time.Time) string {
			return t.Format("2006-01-02")
		})
	}

	// keep_weekly: keep one per ISO week for the last N weeks
	if policy.KeepWeekly > 0 {
		applyBucket(snapshots, policy.KeepWeekly, func(t time.Time) string {
			y, w := t.ISOWeek()
			return fmt.Sprintf("%d-W%02d", y, w)
		})
	}

	// keep_monthly: keep one per month for the last N months
	if policy.KeepMonthly > 0 {
		applyBucket(snapshots, policy.KeepMonthly, func(t time.Time) string {
			return t.Format("2006-01")
		})
	}

	// keep_yearly: keep one per year for the last N years
	if policy.KeepYearly > 0 {
		applyBucket(snapshots, policy.KeepYearly, func(t time.Time) string {
			return t.Format("2006")
		})
	}
}

// applyBucket keeps the first (most recent) snapshot per unique bucket key,
// up to maxBuckets distinct buckets. Only considers snapshots not already kept.
func applyBucket(snapshots []*snapshotEntry, maxBuckets int, keyFn func(time.Time) string) {
	seen := make(map[string]bool)
	for _, s := range snapshots {
		if s.keep {
			continue
		}
		key := keyFn(s.time)
		if seen[key] {
			continue
		}
		if len(seen) >= maxBuckets {
			break
		}
		s.keep = true
		seen[key] = true
	}
}
