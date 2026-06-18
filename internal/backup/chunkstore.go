package backup

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type ChunkStore struct {
	basePath   string
	chunksPath string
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

// Init creates the chunk-store root. Bucket directories (one per 2-byte digest
// prefix, 65536 total) are created lazily on first write via ensureBucket rather
// than eagerly here: eager creation cost ~5s of mkdir syscalls per datastore
// (and dominated test time), while the read/GC/verify paths already tolerate a
// missing bucket by skipping it. The lazy path keeps the on-disk layout
// identical, just deferred.
func (cs *ChunkStore) Init() error {
	if err := os.MkdirAll(cs.chunksPath, 0755); err != nil {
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
	return os.MkdirAll(filepath.Dir(chunkFilePath), 0755)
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

// writeChunkFile writes data to a fresh file at path, fsyncs it to durable
// storage, and closes it, returning the first error from write, fsync, or close.
// The Close() error is checked deliberately: a discarded close can hide a failed
// flush and let a truncated/corrupt chunk be renamed into the store (CWE-252).
func writeChunkFile(path string, data []byte) (retErr error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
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
	if cs.HasChunk(hexDigest) {
		return true, nil
	}

	// Verify SHA256 on uncompressed data (standard verification)
	actual := sha256.Sum256(data)
	actualHex := hex.EncodeToString(actual[:])
	if actualHex != hexDigest {
		return false, fmt.Errorf("chunk digest mismatch: expected %s, got %s", hexDigest, actualHex)
	}

	// Compress before writing to disk
	compressed, err := chunkfmt.CompressChunk(data)
	if err != nil {
		return false, fmt.Errorf("compress chunk: %w", err)
	}

	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return false, err
	}
	if err := ensureBucket(p); err != nil {
		return false, fmt.Errorf("create chunk bucket: %w", err)
	}

	// Race-safe: unique tmp name per writer
	tmp := p + ".tmp." + randomSuffix()
	if err := writeChunkFile(tmp, compressed); err != nil {
		os.Remove(tmp)
		return false, err
	}

	if err := os.Rename(tmp, p); err != nil {
		// Another writer may have placed it between HasChunk and now
		os.Remove(tmp)
		if cs.HasChunk(hexDigest) {
			return true, nil
		}
		return false, fmt.Errorf("rename chunk: %w", err)
	}
	cs.recordChunk(hexDigest, int64(len(compressed)))
	return false, nil
}

// PutChunkRaw stores pre-compressed data without re-compressing.
// Use this when the client has already compressed the chunk.
func (cs *ChunkStore) PutChunkRaw(hexDigest string, compressedData []byte) (bool, error) {
	if cs.HasChunk(hexDigest) {
		return true, nil
	}

	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return false, err
	}
	if err := ensureBucket(p); err != nil {
		return false, fmt.Errorf("create chunk bucket: %w", err)
	}

	tmp := p + ".tmp." + randomSuffix()
	if err := writeChunkFile(tmp, compressedData); err != nil {
		os.Remove(tmp)
		return false, err
	}

	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		if cs.HasChunk(hexDigest) {
			return true, nil
		}
		return false, fmt.Errorf("rename chunk: %w", err)
	}
	cs.recordChunk(hexDigest, int64(len(compressedData)))
	return false, nil
}

// PutChunkVerified stores client-compressed data after decompressing it and
// confirming the plaintext hashes to hexDigest. Use for the "compressed" upload
// mode, where the client compressed the chunk but the digest is over the
// plaintext. Rejects both corrupt compression and digest mismatch.
func (cs *ChunkStore) PutChunkVerified(hexDigest string, compressedData []byte) (bool, error) {
	if cs.HasChunk(hexDigest) {
		return true, nil
	}
	plain, err := chunkfmt.DecompressChunk(compressedData)
	if err != nil {
		return false, fmt.Errorf("decompress chunk for verification: %w", err)
	}
	actual := sha256.Sum256(plain)
	actualHex := hex.EncodeToString(actual[:])
	if actualHex != hexDigest {
		return false, fmt.Errorf("chunk digest mismatch: expected %s, got %s", hexDigest, actualHex)
	}
	return cs.PutChunkRaw(hexDigest, compressedData)
}

// PutChunkEncrypted stores pre-encrypted data without compression or digest verification.
// The hexDigest is the SHA256 of the original plaintext, provided by the client.
// Encrypted data is incompressible, so it's stored as-is.
func (cs *ChunkStore) PutChunkEncrypted(hexDigest string, encryptedData []byte) (bool, error) {
	if cs.HasChunk(hexDigest) {
		return true, nil
	}

	p, err := cs.chunkPath(hexDigest)
	if err != nil {
		return false, err
	}
	if err := ensureBucket(p); err != nil {
		return false, fmt.Errorf("create chunk bucket: %w", err)
	}

	tmp := p + ".tmp." + randomSuffix()
	if err := writeChunkFile(tmp, encryptedData); err != nil {
		os.Remove(tmp)
		return false, err
	}

	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		if cs.HasChunk(hexDigest) {
			return true, nil
		}
		return false, fmt.Errorf("rename chunk: %w", err)
	}
	cs.recordChunk(hexDigest, int64(len(encryptedData)))
	return false, nil
}

// GetChunkEncrypted returns raw stored data without decompression.
// Use this for encrypted chunks that were stored via PutChunkEncrypted.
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
	compressed, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return chunkfmt.DecompressChunk(compressed)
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
			if e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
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
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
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
			if strings.HasSuffix(e.Name(), ".tmp") {
				os.Remove(filepath.Join(dir, e.Name()))
				cleaned++
			}
		}
	}
	return cleaned
}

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
