package backup

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type ChunkStore struct {
	basePath   string
	chunksPath string
	// encKey, when non-nil, is the AES-256-GCM key chunks are encrypted with at
	// rest. It is the encryption SUBKEY derived from the datastore master key
	// (HKDF), never the master key itself. Nil means plaintext-at-rest (legacy /
	// explicit opt-out); the default server path always sets it.
	encKey *[32]byte
}

type ChunkStats struct {
	TotalChunks int64  `json:"total_chunks"`
	TotalBytes  int64  `json:"total_bytes"`
	TotalHuman  string `json:"total_human"`
}

func NewChunkStore(datastorePath string) *ChunkStore {
	return &ChunkStore{
		basePath:   datastorePath,
		chunksPath: filepath.Join(datastorePath, ".chunks"),
	}
}

// NewEncryptedChunkStore returns a chunk store that encrypts chunks at rest with
// the datastore's master key. It loads (or, on first use, generates) the
// per-datastore master key and uses its HKDF-derived encryption subkey. This is
// the default ingest/restore path (SA-004).
func NewEncryptedChunkStore(datastorePath string) (*ChunkStore, error) {
	mk, err := chunkfmt.LoadOrCreateMasterKey(datastorePath)
	if err != nil {
		return nil, fmt.Errorf("load datastore key: %w", err)
	}
	cs := NewChunkStore(datastorePath)
	cs.SetEncryptionKey(mk.EncryptionKey())
	return cs, nil
}

// SetEncryptionKey turns on at-rest encryption with the given AES-256-GCM key.
// Pass the HKDF-derived encryption subkey, not the master key.
func (cs *ChunkStore) SetEncryptionKey(key [32]byte) {
	k := key
	cs.encKey = &k
}

// Encrypted reports whether this store encrypts chunks at rest.
func (cs *ChunkStore) Encrypted() bool { return cs.encKey != nil }

// sealForDisk produces the bytes to persist for plaintext: zstd-compress, then
// (if a key is set) AES-256-GCM encrypt. Encryption is applied last so the
// on-disk bytes are indistinguishable from random.
func (cs *ChunkStore) sealForDisk(plaintext []byte) ([]byte, error) {
	compressed, err := chunkfmt.CompressChunk(plaintext)
	if err != nil {
		return nil, fmt.Errorf("compress chunk: %w", err)
	}
	if cs.encKey == nil {
		return compressed, nil
	}
	return chunkfmt.EncryptChunk(*cs.encKey, compressed)
}

// openFromDisk reverses sealForDisk: (if a key is set) decrypt, then decompress.
func (cs *ChunkStore) openFromDisk(stored []byte) ([]byte, error) {
	data := stored
	if cs.encKey != nil {
		dec, err := chunkfmt.DecryptChunk(*cs.encKey, stored)
		if err != nil {
			return nil, fmt.Errorf("decrypt chunk: %w", err)
		}
		data = dec
	}
	return chunkfmt.DecompressChunk(data)
}

// Init creates the chunk-store root. Bucket directories (one per 2-byte digest
// prefix, 65536 total) are created lazily on first write via ensureBucket rather
// than eagerly here: eager creation cost ~5s of mkdir syscalls per datastore
// (and dominated test time), while the read/GC/verify paths already tolerate a
// missing bucket by skipping it. The lazy path keeps the on-disk layout
// identical, just deferred.
func (cs *ChunkStore) Init() error {
	// Backup data is owner-only (SA-020 / EBS-91): 0700 dirs, 0600 files.
	// A chunk store made now, in a datastore with no backup folder, is a new
	// datastore: its list of backups starts here, complete (EBS-220). That the
	// list exists goes on record first, and a failure to record it stops here,
	// before the chunk folder is made, so the next try starts over: a list
	// nobody knows about protects nothing once it is lost.
	datastorePath := filepath.Dir(cs.chunksPath)
	_, serr := os.Stat(cs.chunksPath)
	fresh := errors.Is(serr, fs.ErrNotExist) && freshDatastore(datastorePath)
	if fresh && !InventoryStarted(datastorePath) {
		if err := MarkInventoryStarted(datastorePath); err != nil {
			return fmt.Errorf("record the datastore's list of backups: %w", err)
		}
	}
	if fresh {
		// Before the chunk folder: a second upload that finds the chunk
		// folder made must find the list there too.
		if err := os.MkdirAll(datastorePath, 0700); err != nil {
			return fmt.Errorf("create datastore folder %s: %w", datastorePath, err)
		}
		// A chunk folder without its list would let the first backups go
		// unlisted, so no list means no chunk folder: the next try starts over.
		if err := startInventory(datastorePath); err != nil {
			return fmt.Errorf("start the datastore's list of backups: %w", err)
		}
	}
	if err := os.MkdirAll(cs.chunksPath, 0700); err != nil {
		return fmt.Errorf("create chunk root %s: %w", cs.chunksPath, err)
	}
	return nil
}

func (cs *ChunkStore) IsInitialized() bool {
	_, err := os.Stat(cs.chunksPath)
	return err == nil
}

func (cs *ChunkStore) chunkPath(hexDigest string) (string, error) {
	if !validDigest(hexDigest) {
		return "", fmt.Errorf("invalid digest: %s", hexDigest)
	}
	return filepath.Join(cs.chunksPath, hexDigest[:4], hexDigest), nil
}

// ensureBucket creates the 2-byte-prefix bucket directory for a chunk path if it
// does not yet exist. Cheap and idempotent; called on the write path so a chunk
// can be renamed into place without Init having pre-created all 65536 buckets.
func ensureBucket(chunkFilePath string) error {
	return os.MkdirAll(filepath.Dir(chunkFilePath), 0700)
}

// recordChunk best-effort registers a newly-written chunk in the DB index so GC
// can enumerate from the DB. Index failures never fail a write — a missing entry
// is recovered by GC's migration/rebuild.
func (cs *ChunkStore) recordChunk(hexDigest string, size int64) {
	idx, err := OpenChunkIndex(cs.basePath)
	if err != nil {
		log.Printf("[chunkindex] open failed for %s: %v", cs.basePath, err)
		return
	}
	if err := idx.AddChunk(hexDigest, size); err != nil {
		log.Printf("[chunkindex] record %s failed: %v", hexDigest[:12], err)
	}
}

func (cs *ChunkStore) HasChunk(hexDigest string) bool {
	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// MarkInUse reports whether the chunk is on disk and, when its file is older
// than since, sets the file's time to now. An upload that is told "already
// here" relies on the chunk before its index, the only thing that tells GC the
// chunk is in use, has arrived; GC never sweeps a file as new as the oldest
// upload in progress, so the fresh time keeps it (EBS-218). It reports false
// when the chunk is gone or cannot be marked, so the caller stores it again.
func (cs *ChunkStore) MarkInUse(hexDigest string, since time.Time) bool {
	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return false
	}
	// Held against GC's sweep, which checks a chunk's time and deletes it
	// under the same lock: a chunk marked here is never deleted by a sweep
	// that looked at it a moment earlier.
	l := sweepLock(cs.basePath)
	l.sweep.RLock()
	defer l.sweep.RUnlock()
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	if info.ModTime().Before(since) {
		// One mark at a time reads the clock and writes the time, so a mark
		// that stalls can never put an older time over a newer one.
		l.mark.Lock()
		defer l.mark.Unlock()
		now := time.Now()
		if err := os.Chtimes(p, now, now); err != nil {
			return false
		}
	}
	return true
}

// reused is MarkInUse for a chunk sent again: whoever sent it is relying on
// it from now on.
func (cs *ChunkStore) reused(hexDigest string) bool {
	return cs.MarkInUse(hexDigest, time.Now())
}

// chunkTimeLocks keeps GC's sweep and the marks of reused chunks apart on one
// datastore: sweep is held for reading by a mark and for writing by the sweep
// around each check-and-delete; mark orders the marks among themselves.
type chunkTimeLocks struct {
	sweep sync.RWMutex
	mark  sync.Mutex
}

var (
	sweepLocksMu sync.Mutex
	sweepLocks   = map[string]*chunkTimeLocks{}
)

func sweepLock(datastorePath string) *chunkTimeLocks {
	key := filepath.Clean(datastorePath)
	sweepLocksMu.Lock()
	defer sweepLocksMu.Unlock()
	l := sweepLocks[key]
	if l == nil {
		l = &chunkTimeLocks{}
		sweepLocks[key] = l
	}
	return l
}

// writeChunkFile writes data to a fresh file at path, fsyncs it to durable
// storage, and closes it, returning the first error from write, fsync, or close.
// The Close() error is checked deliberately: a discarded close can hide a failed
// flush and let a truncated/corrupt chunk be renamed into the store (CWE-252).
func writeChunkFile(path string, data []byte) (retErr error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create tmp: %w", err)
	}
	defer func() {
		if cerr := f.Close(); retErr == nil && cerr != nil {
			retErr = fmt.Errorf("close chunk: %w", cerr)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write chunk: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync chunk: %w", err)
	}
	return nil
}

func (cs *ChunkStore) PutChunk(hexDigest string, data []byte) (bool, error) {
	if cs.reused(hexDigest) {
		return true, nil
	}

	// Verify SHA256 on uncompressed data (standard verification)
	actual := sha256.Sum256(data)
	actualHex := hex.EncodeToString(actual[:])
	if actualHex != hexDigest {
		return false, fmt.Errorf("chunk digest mismatch: expected %s, got %s", hexDigest, actualHex)
	}

	// Compress (and, if a key is set, encrypt) before writing to disk.
	stored, err := cs.sealForDisk(data)
	if err != nil {
		return false, err
	}
	return cs.writeStored(hexDigest, stored)
}

// ReplaceChunk stores data under hexDigest in this store's form, replacing
// whatever file is there in one rename: until the new copy is complete on
// disk, the old one stays readable, so a full disk or a failed write never
// loses a chunk.
func (cs *ChunkStore) ReplaceChunk(hexDigest string, data []byte) error {
	MarkChanged(cs.basePath)
	actual := sha256.Sum256(data)
	if hex.EncodeToString(actual[:]) != hexDigest {
		return fmt.Errorf("chunk digest mismatch for %s", hexDigest)
	}
	stored, err := cs.sealForDisk(data)
	if err != nil {
		return err
	}
	_, err = cs.writeStored(hexDigest, stored)
	return err
}

// writeStored atomically persists already-sealed bytes under hexDigest. Callers
// MUST have verified the bytes correspond to hexDigest first.
func (cs *ChunkStore) writeStored(hexDigest string, stored []byte) (bool, error) {
	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return false, err
	}
	MarkChanged(cs.basePath)
	if err := ensureBucket(p); err != nil {
		return false, fmt.Errorf("create chunk bucket: %w", err)
	}

	// Race-safe: unique tmp name per writer. Name shape is "<digest>.tmp.<hex>";
	// isTmpName must match this exact shape so CleanupTmpFiles reaps orphans and
	// the chunk-enumeration paths skip them (EBS-117).
	tmp := p + ".tmp." + randomSuffix()
	if err := writeChunkFile(tmp, stored); err != nil {
		os.Remove(tmp)
		return false, err
	}

	if err := os.Rename(tmp, p); err != nil {
		// Another writer may have placed it between HasChunk and now
		os.Remove(tmp)
		if cs.reused(hexDigest) {
			return true, nil
		}
		return false, fmt.Errorf("rename chunk: %w", err)
	}
	cs.recordChunk(hexDigest, int64(len(stored)))
	return false, nil
}

// PutChunkRaw stores already-sealed on-disk bytes verbatim under hexDigest. It
// is the INTERNAL, trusted relay path: a same-key local copy (verify-repair) or
// a cross-key encrypted sync where the bytes are opaque ciphertext from another
// EBS and cannot be opened here. The digest comes from the origin's index, not
// from an untrusted client, so no content check is possible or needed.
//
// This path is NOT reachable from the HTTP ingest handler — the attacker-facing
// upload modes (plain/compressed) all hash-verify before storing (SA-005). Do
// not wire PutChunkRaw to any client-supplied digest.
func (cs *ChunkStore) PutChunkRaw(hexDigest string, storedData []byte) (bool, error) {
	if cs.reused(hexDigest) {
		return true, nil
	}
	return cs.writeStored(hexDigest, storedData)
}

// PutChunkStoredVerified stores sealed bytes fetched from somewhere untrusted,
// such as a cloud bucket, only after opening them with this store's key and
// confirming they hash to hexDigest (EBS-212).
func (cs *ChunkStore) PutChunkStoredVerified(hexDigest string, storedData []byte) (bool, error) {
	if cs.reused(hexDigest) {
		return true, nil
	}
	if err := cs.verifyStored(hexDigest, storedData); err != nil {
		return false, err
	}
	return cs.writeStored(hexDigest, storedData)
}

// verifyStored confirms on-disk bytes reconstruct to hexDigest: open (decrypt if
// keyed, decompress) and compare the plaintext SHA256. This is the SA-005 guard
// applied to every client-reachable "trust the bytes" write path.
func (cs *ChunkStore) verifyStored(hexDigest string, storedData []byte) error {
	plain, err := cs.openFromDisk(storedData)
	if err != nil {
		return fmt.Errorf("verify chunk %s: %w", hexDigest, err)
	}
	actual := sha256.Sum256(plain)
	actualHex := hex.EncodeToString(actual[:])
	if actualHex != hexDigest {
		return fmt.Errorf("chunk digest mismatch: expected %s, got %s", hexDigest, actualHex)
	}
	return nil
}

// PutChunkVerified stores client-compressed data after decompressing it and
// confirming the plaintext hashes to hexDigest. Use for the "compressed" upload
// mode, where the client compressed the chunk but the digest is over the
// plaintext. The chunk is re-sealed for disk (re-compressed and, if the store is
// keyed, encrypted), so it is never persisted as plaintext. Rejects both corrupt
// compression and digest mismatch.
func (cs *ChunkStore) PutChunkVerified(hexDigest string, compressedData []byte) (bool, error) {
	if cs.reused(hexDigest) {
		return true, nil
	}
	plain, err := chunkfmt.DecompressChunk(compressedData)
	if err != nil {
		return false, fmt.Errorf("decompress chunk for verification: %w", err)
	}
	return cs.PutChunk(hexDigest, plain)
}

// GetChunkEncrypted returns the verbatim on-disk bytes (sealed: compressed and,
// if keyed, encrypted) without opening them. Used by sync/cloud push to relay a
// chunk to another store intact.
func (cs *ChunkStore) GetChunkEncrypted(hexDigest string) ([]byte, error) {
	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func (cs *ChunkStore) GetChunk(hexDigest string) ([]byte, error) {
	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return nil, err
	}
	stored, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return cs.openFromDisk(stored)
}

func (cs *ChunkStore) GetChunkVerified(hexDigest string) ([]byte, error) {
	data, err := cs.GetChunk(hexDigest)
	if err != nil {
		return nil, err
	}
	// Verify SHA256 of the decompressed data
	actual := sha256.Sum256(data)
	actualHex := hex.EncodeToString(actual[:])
	if actualHex != hexDigest {
		return nil, fmt.Errorf("corrupt chunk %s: decompressed digest is %s", hexDigest, actualHex)
	}
	return data, nil
}

func (cs *ChunkStore) VerifyChunk(hexDigest string) error {
	_, err := cs.GetChunkVerified(hexDigest)
	return err
}

func (cs *ChunkStore) DeleteChunk(hexDigest string) error {
	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func (cs *ChunkStore) Stats() ChunkStats {
	var count, bytes int64
	for i := 0; i < 65536; i++ {
		dir := filepath.Join(cs.chunksPath, fmt.Sprintf("%04x", i))
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || isTmpName(e.Name()) {
				continue
			}
			atomic.AddInt64(&count, 1)
			if info, err := e.Info(); err == nil {
				atomic.AddInt64(&bytes, info.Size())
			}
		}
	}
	return ChunkStats{
		TotalChunks: count,
		TotalBytes:  bytes,
		TotalHuman:  FormatSize(uint64(bytes)),
	}
}

func (cs *ChunkStore) ListAllDigests() ([]string, error) {
	var digests []string
	for i := 0; i < 65536; i++ {
		dir := filepath.Join(cs.chunksPath, fmt.Sprintf("%04x", i))
		entries, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue // buckets are made on first use
		}
		if err != nil {
			// A bucket that cannot be listed may hold chunks: saying it is
			// empty would hide them from whoever asked.
			return nil, fmt.Errorf("list chunk bucket %04x: %w", i, err)
		}
		for _, e := range entries {
			if e.IsDir() || isTmpName(e.Name()) {
				continue
			}
			if validDigest(e.Name()) {
				digests = append(digests, e.Name())
			}
		}
	}
	return digests, nil
}

func (cs *ChunkStore) CleanupTmpFiles() int {
	cleaned := 0
	for i := 0; i < 65536; i++ {
		dir := filepath.Join(cs.chunksPath, fmt.Sprintf("%04x", i))
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if isTmpName(e.Name()) {
				os.Remove(filepath.Join(dir, e.Name()))
				cleaned++
			}
		}
	}
	return cleaned
}

// isTmpName reports whether name is an in-flight chunk temp file. Temp chunks
// are written as "<digest>.tmp.<hex>" (see writeStored), so a plain
// strings.HasSuffix(name, ".tmp") never matched them and orphans leaked
// forever (EBS-117). Matching the ".tmp." infix catches the real shape while
// never matching a 64-char hex chunk filename (which contains no dot).
func isTmpName(name string) bool {
	return strings.Contains(name, ".tmp")
}

// ValidDigest reports whether s is a chunk digest: 64 lower-case hex digits.
func ValidDigest(s string) bool { return validDigest(s) }

func validDigest(hexDigest string) bool {
	if len(hexDigest) != 64 {
		return false
	}
	for _, c := range hexDigest {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func NormalizeDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	return strings.ToLower(strings.TrimSpace(d))
}

func randomSuffix() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func FormatSize(bytes uint64) string {
	if bytes == 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	size := float64(bytes)
	for size >= 1024 && i < len(units)-1 {
		size /= 1024
		i++
	}
	return fmt.Sprintf("%.2f %s", size, units[i])
}
