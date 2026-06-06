package backup

import (
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type GCResult struct {
	ChunksTotal      int    `json:"chunks_total"`
	ChunksReferenced int    `json:"chunks_referenced"`
	ChunksRemoved    int    `json:"chunks_removed"`
	BytesFreed       int64  `json:"bytes_freed"`
	BytesFreedHuman  string `json:"bytes_freed_human"`
}

func RunGC(datastorePath string) (*GCResult, error) {
	return RunGCWithProgress(datastorePath, nil)
}

// RunGCWithProgress runs garbage collection using the DB-backed chunk index:
// liveness is recomputed from the snapshot index files (the ground truth, read
// in their real binary format), refcounts are rebuilt in the index, and only
// chunks with refcount 0 are swept. Enumeration is O(rows) over the index — no
// filesystem walk of the whole chunk store, and no dependence on atime. The
// index self-heals on each run, so a crashed/stale index can never cause a
// referenced chunk to be deleted. onProgress may be nil.
func RunGCWithProgress(datastorePath string, onProgress func(cur, total int, stage string)) (*GCResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "scanning index files")

	cs := NewChunkStore(datastorePath)
	if !cs.IsInitialized() {
		return nil, fmt.Errorf("chunk store not initialized at %s", datastorePath)
	}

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

	// Recompute liveness from the authoritative index files, then rebuild
	// refcounts in the DB.
	referenced, err := collectReferencedDigests(datastorePath)
	if err != nil {
		return nil, fmt.Errorf("scan index files: %w", err)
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
	for i, digest := range zero {
		if i%256 == 0 {
			report(i, len(zero), "sweeping unreferenced chunks")
		}
		p, perr := cs.chunkPath(digest)
		if perr != nil {
			continue
		}
		if info, serr := os.Stat(p); serr == nil {
			if derr := cs.DeleteChunk(digest); derr != nil {
				log.Printf("[gc] failed to delete chunk %s: %v", digest[:12], derr)
				continue
			}
			result.ChunksRemoved++
			result.BytesFreed += info.Size()
		}
		// Drop the row regardless (reconciles rows whose file is already gone).
		deleted = append(deleted, digest)
	}
	if err := idx.Delete(deleted); err != nil {
		log.Printf("[gc] index row cleanup failed: %v", err)
	}

	result.BytesFreedHuman = FormatSize(uint64(result.BytesFreed))
	log.Printf("[gc] complete: %d total, %d referenced, %d removed, %s freed",
		result.ChunksTotal, result.ChunksReferenced, result.ChunksRemoved, result.BytesFreedHuman)
	return result, nil
}

// collectReferencedDigests scans every snapshot index file under the datastore
// (skipping the chunk store) and returns the set of referenced chunk digests.
func collectReferencedDigests(datastorePath string) (map[string]struct{}, error) {
	referenced := make(map[string]struct{})
	chunksDir := filepath.Join(datastorePath, ".chunks")
	err := filepath.WalkDir(datastorePath, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path == chunksDir {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if !strings.HasSuffix(name, ".fidx") && !strings.HasSuffix(name, ".didx") {
			return nil
		}
		digs, derr := digestsFromIndexFile(path)
		if derr != nil {
			// Fail closed: a chunk could be referenced by this index, so we must
			// not proceed to sweep (that would risk deleting live data). Abort
			// the GC and surface the bad index instead.
			return fmt.Errorf("unreadable index %s: %w", path, derr)
		}
		for _, dig := range digs {
			referenced[dig] = struct{}{}
		}
		return nil
	})
	return referenced, err
}

// SnapshotDigests returns the unique chunk digests referenced by one snapshot
// directory's index files (used by GC, sync, and cloud push).
func SnapshotDigests(snapDir string) ([]string, error) {
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !strings.HasSuffix(name, ".fidx") && !strings.HasSuffix(name, ".didx") {
			continue
		}
		digs, derr := digestsFromIndexFile(filepath.Join(snapDir, e.Name()))
		if derr != nil {
			return nil, derr
		}
		for _, d := range digs {
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out, nil
}

// digestsFromIndexFile reads a .fidx or .didx in its real binary format and
// returns the hex digests it references. (Replaces a text scanner that silently
// missed digests in binary index files — a latent data-loss bug in GC + verify.)
func digestsFromIndexFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	lower := strings.ToLower(path)
	var out []string
	switch {
	case strings.HasSuffix(lower, ".fidx"):
		_, digs, err := ReadFixedIndex(f)
		if err != nil {
			return nil, err
		}
		for _, d := range digs {
			out = append(out, hex.EncodeToString(d[:]))
		}
	case strings.HasSuffix(lower, ".didx"):
		_, entries, err := chunkfmt.ReadDynamicIndex(f)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			out = append(out, hex.EncodeToString(e.Digest[:]))
		}
	}
	return out, nil
}
