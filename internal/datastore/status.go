package datastore

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

type GCStatus struct {
	LastGCTime  *time.Time `json:"last_gc_time"`
	DedupFactor float64    `json:"dedup_factor"`
	// LastGC is what the last collection freed; LastCleanup is the last
	// scheduled prune-and-collect pass (EOS-2704).
	LastGC      *bkp.GCResult      `json:"last_gc,omitempty"`
	LastCleanup *bkp.CleanupReport `json:"last_cleanup,omitempty"`
}

type Status struct {
	Total        uint64  `json:"total"`
	Used         uint64  `json:"used"`
	Available    uint64  `json:"available"`
	UsagePercent float64 `json:"usage_percent"`
	BackupCount  int     `json:"backup_count"`
	ChunkCount   int64   `json:"chunk_count"`
	ChunkBytes   int64   `json:"chunk_bytes"`
	ChunkHuman   string  `json:"chunk_human"`
	DedupRatio   float64 `json:"dedup_ratio"`
	// ChunkStatsAt is when the chunk figures above were measured; nil means no
	// scan has finished yet, and the chunk figures are not yet meaningful
	// (EBS-178). Disk usage and backup counts are always current.
	ChunkStatsAt *time.Time `json:"chunk_stats_at"`
	GC           GCStatus   `json:"gc_status"`
}

func GetStatus(datastorePath string) (*Status, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(datastorePath, &stat); err != nil {
		return nil, err
	}

	total := stat.Blocks * uint64(stat.Bsize)
	available := stat.Bavail * uint64(stat.Bsize)
	used := total - (stat.Bfree * uint64(stat.Bsize))

	var usagePct float64
	if total > 0 {
		usagePct = float64(used) / float64(total) * 100
	}

	backupCount := countBackupFiles(datastorePath)

	chunks := chunkCache.get(datastorePath)

	totalBackupSize := sumManifestSizes(datastorePath)
	dedupRatio := 1.0
	if chunks.bytes > 0 {
		dedupRatio = float64(totalBackupSize) / float64(chunks.bytes)
	}

	var chunkStatsAt *time.Time
	if chunks.computed {
		at := chunks.at
		chunkStatsAt = &at
	}

	cleanup, _ := bkp.LoadState(datastorePath)

	return &Status{
		Total:        total,
		Used:         used,
		Available:    available,
		UsagePercent: usagePct,
		BackupCount:  backupCount,
		ChunkCount:   chunks.count,
		ChunkBytes:   chunks.bytes,
		ChunkHuman:   formatBytes(uint64(chunks.bytes)),
		DedupRatio:   dedupRatio,
		ChunkStatsAt: chunkStatsAt,
		GC: GCStatus{
			LastGCTime:  cleanup.LastGCTime,
			DedupFactor: dedupRatio,
			LastGC:      cleanup.LastGC,
			LastCleanup: cleanup.LastCleanup,
		},
	}, nil
}

func sumManifestSizes(datastorePath string) int64 {
	var total int64
	for _, typeName := range []string{"vm", "ct", "host"} {
		typePath := filepath.Join(datastorePath, typeName)
		idEntries, err := os.ReadDir(typePath)
		if err != nil {
			continue
		}
		for _, idEntry := range idEntries {
			if !idEntry.IsDir() {
				continue
			}
			snapPath := filepath.Join(typePath, idEntry.Name())
			snapEntries, err := os.ReadDir(snapPath)
			if err != nil {
				continue
			}
			for _, snapEntry := range snapEntries {
				if !snapEntry.IsDir() {
					continue
				}
				indexPath := filepath.Join(snapPath, snapEntry.Name(), "index.json")
				data, err := os.ReadFile(indexPath)
				if err != nil {
					continue
				}
				var m struct {
					TotalSize int64 `json:"total_size"`
				}
				if json.Unmarshal(data, &m) == nil {
					total += m.TotalSize
				}
			}
		}
	}
	return total
}

// scanChunkStats answers from the chunk index when it can: counting 65536 shard
// directories on a store holding millions of chunks took longer than anyone
// waited, so the figure stayed at zero (EOS-2704). The index is exact for every
// chunk written through the server and costs one query. A store whose index is
// empty, or holds rows with no recorded size, falls back to the directory walk.
func scanChunkStats(datastorePath string) (int64, int64) {
	if _, err := os.Stat(bkp.ChunkIndexPath(datastorePath)); err == nil {
		if idx, err := bkp.OpenChunkIndex(datastorePath); err == nil {
			if count, bytes, unsized, err := idx.Stats(); err == nil && count > 0 && unsized == 0 {
				return count, bytes
			}
		}
	}
	return walkChunkStats(datastorePath)
}

func walkChunkStats(datastorePath string) (int64, int64) {
	chunksPath := filepath.Join(datastorePath, ".chunks")
	var count, bytes int64
	for i := 0; i < 65536; i++ {
		dir := filepath.Join(chunksPath, fmt.Sprintf("%04x", i))
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
				continue
			}
			count++
			if info, err := e.Info(); err == nil {
				bytes += info.Size()
			}
		}
	}
	return count, bytes
}

func formatBytes(b uint64) string {
	if b == 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	size := float64(b)
	for size >= 1024 && i < len(units)-1 {
		size /= 1024
		i++
	}
	return fmt.Sprintf("%.2f %s", size, units[i])
}

func countBackupFiles(root string) int {
	count := 0
	chunksDir := filepath.Join(root, ".chunks")
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			// .chunks holds the deduplicated blobs — 65536 shard directories and
			// every chunk in the store. Backup indexes never live there, so
			// descending into it was pure cost: it made a plain status call walk
			// the entire datastore, which is what kept small boxes pegged even
			// after the chunk count itself was moved off the request path
			// (EBS-178).
			if path == chunksDir {
				return fs.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if strings.HasSuffix(name, ".fidx") || strings.HasSuffix(name, ".didx") {
			count++
		}
		return nil
	})
	return count
}
