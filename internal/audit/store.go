// Package audit is EBS's durable, tamper-evident security audit store (EBS-125).
//
// Before this package, EBS emitted "[SECURITY]" events only to the systemd
// journal (pkg/api/auth/seclog.go). The journal is volatile (rotated, host-local,
// trivially editable by root) and not queryable from the product. This package
// adds a durable SQLite store whose rows are joined into a SHA-256 hash chain —
// each row binds the prior row's hash, so deleting, altering, or reordering any
// row breaks the chain and VerifyAuditChain reports exactly where. It mirrors the
// Eight.ly OS approach (EOS-386).
//
// The store is additive: seclog events still go to the journal. Routing those
// events here is best-effort — a store failure must never change an enforcement
// decision or drop the journal line — so callers fire-and-forget via Record.
package audit

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"sync"

	_ "modernc.org/sqlite"
)

// DefaultPath is the on-disk location of the audit database. It lives beside the
// other EBS state under /var/lib/eightly-backup.
const DefaultPath = "/var/lib/eightly-backup/audit.db"

// Store is a hash-chained, SQLite-backed audit log. A single Store wraps one
// *sql.DB; the package also keeps a process-global Store (see SetDefault) that
// the seclog hook writes to.
type Store struct {
	db *sql.DB
	// chainMu serializes the read-tip -> insert -> hash -> update sequence so the
	// per-row hash chain stays well-ordered even under concurrent Record callers.
	chainMu sync.Mutex
}

// Open opens (or creates) the audit store at path and ensures its schema. WAL +
// a single open connection keep writes serialized and crash-safe, matching the
// chunk-index store's settings.
func Open(path string) (*Store, error) {
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS audit_log (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp  DATETIME DEFAULT CURRENT_TIMESTAMP,
		event      TEXT NOT NULL,
		severity   TEXT NOT NULL DEFAULT 'info',
		user       TEXT NOT NULL DEFAULT '',
		ip         TEXT NOT NULL DEFAULT '',
		method     TEXT NOT NULL DEFAULT '',
		path       TEXT NOT NULL DEFAULT '',
		reason     TEXT NOT NULL DEFAULT '',
		prev_hash  TEXT NOT NULL DEFAULT '',
		row_hash   TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("create audit schema: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("create audit index: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the underlying database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Event is one security event to be recorded. Fields mirror the greppable
// seclog line format (event, user, ip, method, path, reason) plus a severity.
type Event struct {
	Event    string
	Severity string
	User     string
	IP       string
	Method   string
	Path     string
	Reason   string
}

// rowHash computes the tamper-evident hash for one audit_log row. It chains the
// prior row's hash with this row's canonical contents (every persisted column
// except row_hash itself). A unit separator (\x1e) delimits fields so content
// can't be shifted across boundaries to forge a collision.
func rowHash(prevHash string, id int64, timestamp, event, severity, user, ip, method, path, reason string) string {
	h := sha256.New()
	h.Write([]byte(prevHash))
	for _, f := range []string{
		strconv.FormatInt(id, 10), timestamp, event, severity, user, ip, method, path, reason,
	} {
		h.Write([]byte{0x1e})
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Record durably appends one event, chaining its hash to the prior row. It
// returns an error for callers that care, but the seclog hook ignores it: a
// failed audit write must never change control flow.
func (s *Store) Record(e Event) error {
	if e.Severity == "" {
		e.Severity = "info"
	}
	s.chainMu.Lock()
	defer s.chainMu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}

	var prevHash string
	// Tip = highest id. ErrNoRows on an empty table leaves prevHash "".
	if err := tx.QueryRow(
		`SELECT COALESCE(row_hash, '') FROM audit_log ORDER BY id DESC LIMIT 1`,
	).Scan(&prevHash); err != nil && err != sql.ErrNoRows {
		tx.Rollback()
		return fmt.Errorf("read chain tip: %w", err)
	}

	res, err := tx.Exec(
		`INSERT INTO audit_log (event, severity, user, ip, method, path, reason, prev_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Event, e.Severity, e.User, e.IP, e.Method, e.Path, e.Reason, prevHash,
	)
	if err != nil {
		tx.Rollback()
		return fmt.Errorf("insert: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		tx.Rollback()
		return fmt.Errorf("last insert id: %w", err)
	}

	// Read back the DB-assigned timestamp so the hash covers exactly what was
	// persisted.
	var timestamp string
	if err := tx.QueryRow(`SELECT timestamp FROM audit_log WHERE id = ?`, id).Scan(&timestamp); err != nil {
		tx.Rollback()
		return fmt.Errorf("read back row: %w", err)
	}

	rh := rowHash(prevHash, id, timestamp, e.Event, e.Severity, e.User, e.IP, e.Method, e.Path, e.Reason)
	if _, err := tx.Exec(`UPDATE audit_log SET row_hash = ? WHERE id = ?`, rh, id); err != nil {
		tx.Rollback()
		return fmt.Errorf("write row hash: %w", err)
	}
	return tx.Commit()
}

// Entry is one persisted audit row, as returned by Query.
type Entry struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	Event     string `json:"event"`
	Severity  string `json:"severity"`
	User      string `json:"user"`
	IP        string `json:"ip"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Reason    string `json:"reason"`
}

// Query returns the most recent rows, newest first, capped at limit (a limit
// <= 0 defaults to 100, and is hard-capped at 1000 to bound the response).
func (s *Store) Query(limit int) ([]Entry, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.Query(
		`SELECT id, timestamp, event, severity, user, ip, method, path, reason
		   FROM audit_log ORDER BY id DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Event, &e.Severity, &e.User, &e.IP, &e.Method, &e.Path, &e.Reason); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ChainResult reports the outcome of VerifyAuditChain.
type ChainResult struct {
	OK           bool   `json:"ok"`
	Rows         int    `json:"rows"`         // rows that participate in the chain (row_hash != '')
	Skipped      int    `json:"skipped"`      // legacy rows with no row_hash (genesis prefix)
	BrokenAtID   int64  `json:"brokenAtId"`   // id of the first row that fails verification (0 if OK)
	BrokenReason string `json:"brokenReason"` // human-readable reason for the break
}

// VerifyAuditChain walks audit_log in id order and recomputes each row's hash,
// confirming both that the stored row_hash matches the row's contents AND that
// each row's prev_hash equals the prior chained row's row_hash. Any altered
// field, deleted interior row, or reordering breaks one of those two invariants
// and is reported. Legacy rows written before the chain existed (row_hash = '')
// are skipped as a genesis prefix; the chain is validated from the first
// hash-bearing row onward (so the store stays backward-compatible).
func (s *Store) VerifyAuditChain() (ChainResult, error) {
	rows, err := s.db.Query(
		`SELECT id, timestamp, event, severity, user, ip, method, path, reason, prev_hash, row_hash
		   FROM audit_log ORDER BY id ASC`,
	)
	if err != nil {
		return ChainResult{}, err
	}
	defer rows.Close()

	var res ChainResult
	res.OK = true
	chainStarted := false
	expectedPrev := "" // the row_hash the next chained row must carry as prev_hash

	for rows.Next() {
		var id int64
		var timestamp, event, severity, user, ip, method, path, reason, prevHash, rh string
		if err := rows.Scan(&id, &timestamp, &event, &severity, &user, &ip, &method, &path, &reason, &prevHash, &rh); err != nil {
			return ChainResult{}, err
		}

		if rh == "" {
			// Legacy / unchained row — part of the genesis prefix.
			res.Skipped++
			continue
		}

		if !chainStarted {
			// First hash-bearing row anchors the chain; its prev_hash is whatever
			// the tip was when chaining began (possibly "").
			chainStarted = true
			expectedPrev = prevHash
		}

		if prevHash != expectedPrev {
			res.OK = false
			res.BrokenAtID = id
			res.BrokenReason = "prev_hash does not match prior row (row deleted or reordered)"
			return res, nil
		}

		want := rowHash(prevHash, id, timestamp, event, severity, user, ip, method, path, reason)
		if want != rh {
			res.OK = false
			res.BrokenAtID = id
			res.BrokenReason = "row_hash mismatch (row contents altered)"
			return res, nil
		}

		res.Rows++
		expectedPrev = rh
	}
	if err := rows.Err(); err != nil {
		return ChainResult{}, err
	}
	return res, nil
}

// --- process-global default store + seclog hook ---

var (
	defaultMu sync.RWMutex
	def       *Store
)

// SetDefault installs the process-global audit store that Record (the package
// function) and the seclog hook write to. Pass nil to disable. Idempotent.
func SetDefault(s *Store) {
	defaultMu.Lock()
	def = s
	defaultMu.Unlock()
}

// Default returns the process-global store (may be nil).
func Default() *Store {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return def
}

// Record routes an event to the process-global store, if one is installed. It is
// best-effort and non-fatal: a nil store is a no-op and a write error is logged
// but never propagated, so a failing audit DB can never break an enforcement
// path. This is the function the auth seclog hook calls.
func Record(e Event) {
	s := Default()
	if s == nil {
		return
	}
	if err := s.Record(e); err != nil {
		log.Printf("[audit] record failed (event=%s): %v", e.Event, err)
	}
}
