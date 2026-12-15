package backup

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// ActiveSessions is the read-only view GC and prune need of the in-flight backup
// sessions, so they never sweep chunks or directories belonging to a backup that
// is still uploading. It is implemented by *session.SessionManager and injected
// from above — internal/backup cannot import internal/session (that package
// imports this one), so the dependency is inverted through this interface.
//
// A backup writes its chunks (refcount 0) to the shared chunk store BEFORE it
// uploads the index files that reference them and finalizes its manifest at
// Finish. During that window the chunks are live but look unreferenced, and the
// snapshot's timestamp directory exists but has no manifest. GC/prune that run
// in that window — and they are triggered on a schedule, on disk mount, and by
// API — would delete live in-flight data (EBS-107). These accessors let GC keep
// such chunks and let prune keep such directories.
type ActiveSessions interface {
	// ActiveSnapDirs returns the absolute snapshot directories of every session
	// that has not yet finished or been cancelled.
	ActiveSnapDirs() []string
	// OldestActiveStart returns the creation time of the oldest active session
	// and true, or the zero time and false when no session is active. GC uses it
	// as a liveness floor: any chunk file written at or after this instant may
	// belong to an in-flight backup whose index is not on disk yet, so it must
	// not be swept regardless of its current refcount.
	OldestActiveStart() (time.Time, bool)
}

// afterIndexScan lets a test act between GC reading the index files and its
// sweep, where an upload that has just begun writes its first chunks.
var afterIndexScan func()

// beforeRebuild lets a test act after the index scan and its checks, before
// the chunk index is rebuilt and the sweep begins.
var beforeRebuild func()

// beforeSweepDelete lets a test act after the sweep has judged a chunk unused
// and before it deletes it, while the sweep still holds its lock.
var beforeSweepDelete func()

type GCResult struct {
	ChunksTotal      int    `json:"chunks_total"`
	ChunksReferenced int    `json:"chunks_referenced"`
	ChunksRemoved    int    `json:"chunks_removed"`
	BytesFreed       int64  `json:"bytes_freed"`
	BytesFreedHuman  string `json:"bytes_freed_human"`
	// SkippedInflight counts unreferenced chunks kept because an upload may
	// still need them; DeleteFailures counts those that could not be deleted.
	// Either means this run left work for a later one.
	SkippedInflight int `json:"skipped_inflight,omitempty"`
	DeleteFailures  int `json:"delete_failures,omitempty"`
	// IndexFailures counts chunk-index updates that failed: the rows of
	// chunks this run removed are still there for a later run to clear.
	IndexFailures int `json:"index_failures,omitempty"`
}

// RunGC runs garbage collection with no active-session coordination. Safe only
// when no backup can be in flight (e.g. tests, or a single-shot offline tool).
// Live server paths must use RunGCSafe so an in-flight backup's chunks are never
// swept (EBS-107).
func RunGC(datastorePath string) (*GCResult, error) {
	return RunGCSafe(datastorePath, nil, nil)
}

// RunGCWithProgress runs GC with progress reporting but no active-session
// coordination. Prefer RunGCSafe on any path where a backup may be uploading.
func RunGCWithProgress(datastorePath string, onProgress func(cur, total int, stage string)) (*GCResult, error) {
	return RunGCSafe(datastorePath, nil, onProgress)
}

// RunGCSafe runs garbage collection using the DB-backed chunk index:
// liveness is recomputed from the snapshot index files (the ground truth, read
// in their real binary format), refcounts are rebuilt in the index, and only
// chunks with refcount 0 are swept. Enumeration is O(rows) over the index — no
// filesystem walk of the whole chunk store, and no dependence on atime. The
// index self-heals on each run, so a crashed/stale index can never cause a
// referenced chunk to be deleted. onProgress may be nil.
//
// active (may be nil) makes the sweep session-aware (EBS-107): chunks referenced
// by index files already written into an active session's snapshot directory are
// added to the referenced set, and — because a backup uploads its chunks before
// its index — any chunk file whose mtime is at or after the oldest active
// session's start time is skipped even if it currently looks unreferenced. The
// liveness floor is sampled BEFORE the index scan so a session that starts
// mid-GC can only widen (never narrow) the protected window.
func RunGCSafe(datastorePath string, active ActiveSessions, onProgress func(cur, total int, stage string)) (*GCResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "scanning index files")

	// The floor is sampled BEFORE any work: nothing written or marked in use
	// at or after it is swept by this run. It is this run's own start, or the
	// start of the oldest upload in progress when that is earlier. An upload
	// that begins while this run is under way was not in the sample, and its
	// chunks are kept because they are newer than this run (EBS-218).
	var (
		sessionFloor   time.Time
		haveFloor      bool
		activeSnapDirs []string
	)
	if active != nil {
		sessionFloor, haveFloor = time.Now(), true
		if oldest, ok := active.OldestActiveStart(); ok && oldest.Before(sessionFloor) {
			sessionFloor = oldest
		}
		activeSnapDirs = active.ActiveSnapDirs()
		// A margin for file systems that record times coarsely, so a chunk
		// written just after the floor is not stamped just below it.
		sessionFloor = sessionFloor.Add(-2 * time.Second)
	}

	cs := NewChunkStore(datastorePath)

	// Recompute liveness from the authoritative index files, then hold the
	// backups against the list of those the server knows it has and against
	// what was just read (EBS-220). A backup gone that the server did not
	// remove, or one naming an index file that was not read, means a disk may
	// be absent: nothing is deleted and the chunk index is left alone.
	reasons, _, scan := fullCheck(datastorePath, activeSnapDirs)
	if len(reasons) > 0 {
		return nil, recordPause(datastorePath, reasons)
	}
	// After the check: a chunk folder that is on an absent disk is a pause,
	// not "never set up".
	if !cs.IsInitialized() {
		return nil, fmt.Errorf("chunk store not initialized at %s", datastorePath)
	}
	referenced := scan.referenced

	idx, err := OpenChunkIndex(datastorePath)
	if err != nil {
		return nil, fmt.Errorf("open chunk index: %w", err)
	}

	// One-time migration for existing datastores: seed the inventory from disk
	// if the index is empty. Subsequent runs are DB-driven.
	n, err := idx.Count()
	if err != nil {
		return nil, fmt.Errorf("count index: %w", err)
	}
	if n == 0 {
		report(0, 0, "indexing chunks (first run)")
		all, err := cs.ListAllDigests()
		if err != nil {
			return nil, fmt.Errorf("list chunks: %w", err)
		}
		if len(all) > 0 {
			if err := idx.Populate(all); err != nil {
				return nil, fmt.Errorf("populate index: %w", err)
			}
		}
	}

	// Fold in chunks already referenced by index files an active session has
	// uploaded into its (non-finalized) snapshot directory (EBS-107). collect
	// above walks the same tree, so these are normally already present — but the
	// session set is the authoritative answer to "is this snapshot live", and a
	// directory can be skipped by the walk on a transient error, so re-add them
	// explicitly. Errors reading an in-flight index are ignored here (the file
	// may be mid-write); the mtime floor below is the backstop for chunks whose
	// index is not on disk at all yet.
	for _, snapDir := range activeSnapDirs {
		_ = StreamSnapshotDigests(snapDir, func(d string) error {
			referenced[d] = struct{}{}
			return nil
		})
	}
	// A last look before anything is counted or deleted: a backup that is
	// here now and was not when the index files were read (its disk came
	// back meanwhile) has chunks this run knows nothing about. This run
	// stops; the next one reads it.
	if beforeRebuild != nil {
		beforeRebuild()
	}
	reasons, finished := lastLook(datastorePath, scan, activeSnapDirs)
	if len(reasons) > 0 {
		return nil, recordPause(datastorePath, reasons)
	}
	// Only now, after the last look: the list must not be what makes an
	// unread backup look newly published to this run.
	if err := noteCollectionProceeds(datastorePath, finished); err != nil {
		if errors.Is(err, errListGone) {
			return nil, recordPause(datastorePath, []PauseReason{{ID: "lost", Text: lostListText}})
		}
		var lf *listFailed
		if errors.As(err, &lf) {
			var reasons []PauseReason
			for _, f := range lf.folders {
				reasons = append(reasons, PauseReason{ID: "list:" + f, Text: "A backup folder could not be listed (" + f + ")"})
			}
			return nil, recordPause(datastorePath, reasons)
		}
		return nil, err
	}
	if err := idx.Rebuild(referenced); err != nil {
		return nil, fmt.Errorf("rebuild refcounts: %w", err)
	}

	total, _ := idx.Count()
	zero, err := idx.ZeroRefDigests()
	if err != nil {
		return nil, fmt.Errorf("list unreferenced chunks: %w", err)
	}

	result := &GCResult{ChunksTotal: int(total), ChunksReferenced: len(referenced)}
	report(0, len(zero), "sweeping unreferenced chunks")
	var deleted []string
	skippedInflight := 0
	sweep := &sweepLock(datastorePath).sweep
	for i, digest := range zero {
		if i%256 == 0 {
			report(i, len(zero), "sweeping unreferenced chunks")
		}
		p, perr := cs.chunkPath(digest)
		if perr != nil {
			continue
		}
		// The time check and the delete happen under one lock, so an upload
		// cannot be told "already here" for a chunk between the two.
		sweep.Lock()
		info, serr := os.Stat(p)
		inFlight := serr == nil && haveFloor && !info.ModTime().Before(sessionFloor)
		var derr error
		if serr == nil && !inFlight {
			if beforeSweepDelete != nil {
				beforeSweepDelete()
			}
			derr = cs.DeleteChunk(digest)
		}
		sweep.Unlock()
		if inFlight {
			// Written, or marked in use, at or after the floor: it may belong to
			// an upload whose index has not landed yet (EBS-107, EBS-218). Keep
			// both the chunk file AND its index row: dropping the row would
			// erase the inventory entry for live data, and the next GC after
			// the upload finishes reconciles it normally.
			skippedInflight++
			continue
		}
		if serr != nil && !errors.Is(serr, fs.ErrNotExist) {
			// It could not be looked at, which is not the same as gone: its row
			// stays, and this run has not finished the job.
			log.Printf("[gc] could not read chunk %s: %v", digest[:12], serr)
			result.DeleteFailures++
			continue
		}
		if derr != nil {
			log.Printf("[gc] failed to delete chunk %s: %v", digest[:12], derr)
			result.DeleteFailures++
			continue
		}
		if serr == nil {
			result.ChunksRemoved++
			result.BytesFreed += info.Size()
		}
		// Drop the row regardless (reconciles rows whose file is already gone).
		deleted = append(deleted, digest)
	}
	if err := idx.Delete(deleted); err != nil {
		log.Printf("[gc] index row cleanup failed: %v", err)
		result.IndexFailures++
	}

	// After the sweep, so chunks just freed are not stat'ed.
	if err := idx.BackfillSizes(func(d string) (int64, bool) {
		p, perr := cs.chunkPath(d)
		if perr != nil {
			return 0, false
		}
		info, serr := os.Stat(p)
		if serr != nil {
			return 0, false
		}
		return info.Size(), true
	}); err != nil {
		log.Printf("[gc] chunk size backfill failed: %v", err)
	}

	result.BytesFreedHuman = FormatSize(uint64(result.BytesFreed))
	result.SkippedInflight = skippedInflight
	if rerr := recordGC(datastorePath, result, time.Now().UTC()); rerr != nil {
		log.Printf("[gc] could not record the finish time: %v", rerr)
	}
	if skippedInflight > 0 {
		log.Printf("[gc] complete: %d total, %d referenced, %d removed, %s freed (%d kept: in-flight backup)",
			result.ChunksTotal, result.ChunksReferenced, result.ChunksRemoved, result.BytesFreedHuman, skippedInflight)
	} else {
		log.Printf("[gc] complete: %d total, %d referenced, %d removed, %s freed",
			result.ChunksTotal, result.ChunksReferenced, result.ChunksRemoved, result.BytesFreedHuman)
	}
	return result, nil
}

// collectReferencedDigests scans every snapshot index file under the datastore
// (skipping the chunk store) and returns the set of referenced chunk digests.
//
// read is the set of index files it read, by path. A folder or entry that
// cannot be looked at aborts the scan: it may hold index files. One that is
// no longer there does not, because the caller then checks that every index
// file a published backup names is in read.
func collectReferencedDigests(datastorePath string) (referenced map[string]struct{}, read map[string]struct{}, err error) {
	referenced = make(map[string]struct{})
	read = make(map[string]struct{})
	chunksDir := filepath.Join(datastorePath, ".chunks")
	removing := filepath.Join(datastorePath, removingDir)
	err = filepath.WalkDir(datastorePath, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("cannot look in %s: %w", path, err)
		}
		if d.IsDir() {
			// Backups being deleted reference nothing that must be kept.
			if path == chunksDir || path == removing {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if !strings.HasSuffix(name, ".fidx") && !strings.HasSuffix(name, ".didx") {
			return nil
		}
		derr := streamDigestsFromIndexFile(path, func(dig string) error {
			referenced[dig] = struct{}{}
			return nil
		})
		if errors.Is(derr, fs.ErrNotExist) {
			// Removed between the listing and the read; not in read.
			return nil
		}
		if derr != nil {
			// Fail closed: a chunk could be referenced by this index, so we must
			// not proceed to sweep (that would risk deleting live data). Abort
			// the GC and surface the bad index instead.
			return fmt.Errorf("unreadable index %s: %w", path, derr)
		}
		read[path] = struct{}{}
		return nil
	})
	return referenced, read, err
}

// StreamSnapshotDigests streams the chunk digests referenced by every .fidx
// and .didx in snapDir without loading any index file or full directory listing
// into memory. A digest referenced more than once may be emitted more than once.
func StreamSnapshotDigests(snapDir string, onDigest func(string) error) error {
	d, err := os.Open(snapDir)
	if err != nil {
		return err
	}
	defer d.Close()

	for {
		entries, rerr := d.ReadDir(4096)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := strings.ToLower(e.Name())
			if !strings.HasSuffix(name, ".fidx") && !strings.HasSuffix(name, ".didx") {
				continue
			}
			if derr := streamDigestsFromIndexFile(filepath.Join(snapDir, e.Name()), onDigest); derr != nil {
				return derr
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// SnapshotDigests returns the unique chunk digests referenced by one snapshot
// directory's index files (used by GC, sync, and cloud push).
func SnapshotDigests(snapDir string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	err := StreamSnapshotDigests(snapDir, func(d string) error {
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// digestsFromIndexFile reads a .fidx or .didx in its real binary format and
// returns the hex digests it references.
func digestsFromIndexFile(path string) ([]string, error) {
	var out []string
	err := streamDigestsFromIndexFile(path, func(d string) error {
		out = append(out, d)
		return nil
	})
	return out, err
}

// streamDigestsFromIndexFile streams a .fidx or .didx in its real binary format
// and calls onDigest for each hex digest in O(1) RAM.
func streamDigestsFromIndexFile(path string, onDigest func(string) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".fidx"):
		_, err := StreamFixedIndex(f, func(d [32]byte) error {
			return onDigest(hex.EncodeToString(d[:]))
		})
		return err
	case strings.HasSuffix(lower, ".didx"):
		// EOS-2453: an OS box's index has no header; StreamDynamicIndex reads both.
		return chunkfmt.StreamDynamicIndex(f, func(e chunkfmt.DynamicEntry) error {
			return onDigest(hex.EncodeToString(e.Digest[:]))
		})
	}
	return nil
}
