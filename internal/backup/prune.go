package backup

import (
	"errors"
	"fmt"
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

type snapshotEntry struct {
	dir  string
	time time.Time
	keep bool
}

// RunPrune applies a retention policy with no active-session coordination. Safe
// only when no backup can be in flight (tests / offline tooling). Live server
// paths must use RunPruneSafe so an in-flight backup's snapshot directory is
// never removed out from under it (EBS-107).
func RunPrune(datastorePath, backupType, backupID string, policy RetentionPolicy, dryRun bool) (*PruneResult, error) {
	return RunPruneSafe(datastorePath, backupType, backupID, policy, dryRun, nil)
}

// RunPruneSafe applies a retention policy to one backup group, skipping any
// snapshot directory that belongs to an active upload session (EBS-107). An
// in-flight snapshot's timestamp directory already exists on disk but has no
// manifest yet, so a retention sweep that runs mid-backup would RemoveAll it and
// destroy the upload in progress. active (may be nil) supplies the set of live
// snapshot directories to force-keep.
func RunPruneSafe(datastorePath, backupType, backupID string, policy RetentionPolicy, dryRun bool, active ActiveSessions) (*PruneResult, error) {
	groupPath := filepath.Join(datastorePath, backupType, backupID)
	entries, err := os.ReadDir(groupPath)
	if err != nil {
		return nil, fmt.Errorf("read group dir %s: %w", groupPath, err)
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
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		t, err := time.Parse("2006-01-02T15:04:05Z", e.Name())
		if err != nil {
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

	result := &PruneResult{DryRun: dryRun}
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
			if err := os.RemoveAll(s.dir); err != nil {
				log.Printf("[prune] failed to remove %s/%s %s: %v", backupType, backupID, ts, err)
				result.Errors = append(result.Errors, PruneError{Snapshot: ts, Reason: deleteReason(err)})
				continue
			}
		}
		result.Removed++
		result.RemovedSnapshots = append(result.RemovedSnapshots, ts)
	}

	verb := "pruned"
	if dryRun {
		verb = "preview"
	}
	log.Printf("[prune] %s %s/%s: kept %d, removed %d, failed %d", verb, backupType, backupID, result.Kept, result.Removed, len(result.Errors))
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
