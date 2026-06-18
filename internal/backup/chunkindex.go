package backup

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

// ChunkIndex is a per-datastore SQLite index of chunks and their reference
// counts. It lets GC enumerate chunks and decide liveness from the DB (O(rows))
// instead of walking the filesystem and relying on atime. The
// index files remain the ground truth — GC recomputes refcounts from them each
// run, so the index can never cause a referenced chunk to be deleted, and a
// crashed/stale index self-heals on the next GC.
type ChunkIndex struct {
	db   *sql.DB
	path string
}

var (
	indexCacheMu sync.Mutex
	indexCache   = map[string]*ChunkIndex{}
)

// ChunkIndexPath is the on-disk location of a datastore's chunk index.
func ChunkIndexPath(datastorePath string) string {
	return filepath.Join(datastorePath, ".chunkindex.db")
}

// OpenChunkIndex opens (or creates) the chunk index for a datastore. Handles are
// cached per path so the hot write path reuses one connection.
func OpenChunkIndex(datastorePath string) (*ChunkIndex, error) {
	indexCacheMu.Lock()
	defer indexCacheMu.Unlock()
	p := ChunkIndexPath(datastorePath)
	if ci, ok := indexCache[p]; ok {
		return ci, nil
	}
	dsn := p + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection serializes access and sidesteps SQLITE_BUSY under the
	// concurrent writes a backup produces.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS chunks (
		digest   TEXT PRIMARY KEY,
		size     INTEGER NOT NULL DEFAULT 0,
		refcount INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("create chunk index schema: %w", err)
	}
	ci := &ChunkIndex{db: db, path: p}
	indexCache[p] = ci
	return ci, nil
}

// Close closes the index and drops it from the cache.
func (ci *ChunkIndex) Close() error {
	indexCacheMu.Lock()
	delete(indexCache, ci.path)
	indexCacheMu.Unlock()
	return ci.db.Close()
}

// CloseAllChunkIndexes closes every cached chunk-index handle and clears the
// cache. Because OpenChunkIndex caches a *sql.DB (and its background
// connectionOpener goroutine) per datastore path for the hot write path, a
// process that opens indexes for many distinct paths — most notably a test
// binary that uses a fresh temp dir per test — would otherwise leak one DB and
// one goroutine per path. Call this from teardown (e.g. a test's TestMain or a
// server shutdown) to release them.
func CloseAllChunkIndexes() error {
	indexCacheMu.Lock()
	defer indexCacheMu.Unlock()
	var firstErr error
	for p, ci := range indexCache {
		if err := ci.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(indexCache, p)
	}
	return firstErr
}

// AddChunk records a chunk in the inventory (no-op if already present). Called
// after a successful chunk write so GC can enumerate from the DB.
func (ci *ChunkIndex) AddChunk(digest string, size int64) error {
	_, err := ci.db.Exec(`INSERT INTO chunks(digest, size, refcount) VALUES(?, ?, 0)
		ON CONFLICT(digest) DO UPDATE SET size=excluded.size WHERE chunks.size=0`, digest, size)
	return err
}

// Count returns the number of chunks in the inventory.
func (ci *ChunkIndex) Count() (int64, error) {
	var n int64
	err := ci.db.QueryRow(`SELECT COUNT(*) FROM chunks`).Scan(&n)
	return n, err
}

// Populate bulk-inserts digests into the inventory (one-time migration of an
// existing datastore). Sizes default to 0; GC stats files only when freeing them.
func (ci *ChunkIndex) Populate(digests []string) error {
	tx, err := ci.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO chunks(digest, size, refcount) VALUES(?, 0, 0)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, d := range digests {
		if _, err := stmt.Exec(d); err != nil {
			stmt.Close()
			tx.Rollback()
			return err
		}
	}
	stmt.Close()
	return tx.Commit()
}

// Rebuild recomputes refcounts from the authoritative referenced set: every
// chunk's refcount becomes 1 if referenced else 0, and any referenced digest
// missing from the inventory is inserted (it exists on disk and is live). This
// is the safety anchor — liveness is always derived from the index files, never
// from atime or a possibly-stale counter.
func (ci *ChunkIndex) Rebuild(referenced map[string]struct{}) error {
	tx, err := ci.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TEMP TABLE IF NOT EXISTS ref(digest TEXT PRIMARY KEY)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ref`); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO ref(digest) VALUES(?)`)
	if err != nil {
		return err
	}
	for d := range referenced {
		if _, err := stmt.Exec(d); err != nil {
			stmt.Close()
			return err
		}
	}
	stmt.Close()
	if _, err := tx.Exec(`UPDATE chunks SET refcount=0`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE chunks SET refcount=1 WHERE digest IN (SELECT digest FROM ref)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO chunks(digest, size, refcount) SELECT digest, 0, 1 FROM ref`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ref`); err != nil {
		return err
	}
	return tx.Commit()
}

// ZeroRefDigests returns the digests of unreferenced chunks (the GC candidates).
func (ci *ChunkIndex) ZeroRefDigests() ([]string, error) {
	rows, err := ci.db.Query(`SELECT digest FROM chunks WHERE refcount=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Delete removes rows for the given digests (after their files are unlinked).
func (ci *ChunkIndex) Delete(digests []string) error {
	if len(digests) == 0 {
		return nil
	}
	tx, err := ci.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`DELETE FROM chunks WHERE digest=?`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, d := range digests {
		if _, err := stmt.Exec(d); err != nil {
			stmt.Close()
			tx.Rollback()
			return err
		}
	}
	stmt.Close()
	return tx.Commit()
}
