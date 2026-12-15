package backup

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// DryRunSource reads a datastore directly from disk with no network, matching
// what the HTTP reader API (pkg/api/reader/handlers.go) serves to an agent.
// It satisfies agent.RestoreSource structurally without importing internal/agent,
// and never writes or creates any file on disk (not even a missing master key).
type DryRunSource struct {
	datastorePath string

	mu     sync.Mutex
	loaded bool
	hasKey bool
	mk     chunkfmt.MasterKey
	cs     *ChunkStore
}

// NewDryRunSource returns a read-only RestoreSource backed by datastorePath.
func NewDryRunSource(datastorePath string) *DryRunSource {
	return &DryRunSource{datastorePath: filepath.Clean(datastorePath)}
}

// ListSnapshots lists the snapshot timestamps under {store}/{typ}/{id}.
func (s *DryRunSource) ListSnapshots(_, typ, id string) ([]string, error) {
	if !validReaderSegment(typ) || !validReaderSegment(id) {
		return nil, fmt.Errorf("invalid path segment")
	}
	dir := filepath.Join(s.datastorePath, typ, id)
	if !withinStoreRoot(s.datastorePath, dir) {
		return nil, fmt.Errorf("invalid path")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// GetManifest reads and checks a snapshot's index.json, matching the server's
// reader handler without ever creating a master key on disk.
func (s *DryRunSource) GetManifest(_, typ, id, ts string) (*chunkfmt.Manifest, error) {
	snapDir, err := s.snapshotDir(typ, id, ts)
	if err != nil {
		return nil, err
	}
	m, err := chunkfmt.ReadManifest(snapDir)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	mk, hasKey, err := s.masterKey()
	if err != nil {
		return nil, fmt.Errorf("load datastore key: %w", err)
	}
	if hasKey {
		if err := chunkfmt.EnforceManifestSignature(m, mk.HMACKey(), chunkfmt.RequireSignedManifests()); err != nil {
			return nil, fmt.Errorf("manifest integrity check failed: %w", err)
		}
	}
	return m, nil
}

// StreamManifest streams a snapshot's index.json one ManifestFile at a time
// without holding the full file list in memory, checking the HMAC signature
// when a datastore master key is present.
func (s *DryRunSource) StreamManifest(_, typ, id, ts string, onFile func(chunkfmt.ManifestFile) error) (*chunkfmt.Manifest, error) {
	snapDir, err := s.snapshotDir(typ, id, ts)
	if err != nil {
		return nil, err
	}
	mk, hasKey, err := s.masterKey()
	if err != nil {
		return nil, fmt.Errorf("load datastore key: %w", err)
	}
	if hasKey {
		// Pass 1: read header fields without emitting to caller yet, then verify
		// the HMAC by streaming index.json directly from disk in O(1) RAM.
		hdr, filesNonNull, err := chunkfmt.StreamManifest(snapDir, nil)
		if err != nil {
			return nil, fmt.Errorf("read manifest: %w", err)
		}
		iter := func(emit func(chunkfmt.ManifestFile) error) error {
			_, _, serr := chunkfmt.StreamManifest(snapDir, emit)
			return serr
		}
		if err := chunkfmt.EnforceManifestSignatureStream(hdr, filesNonNull, iter, mk.HMACKey(), chunkfmt.RequireSignedManifests()); err != nil {
			return nil, fmt.Errorf("manifest integrity check failed: %w", err)
		}
	}
	m, filesNonNull, err := chunkfmt.StreamManifest(snapDir, onFile)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if filesNonNull {
		m.Files = []chunkfmt.ManifestFile{}
	}
	return m, nil
}

// GetFile reads one index or metadata file from a snapshot directory.
func (s *DryRunSource) GetFile(_, typ, id, ts, filename string) ([]byte, error) {
	snapDir, err := s.snapshotDir(typ, id, ts)
	if err != nil {
		return nil, err
	}
	if filename == "" || filepath.Base(filename) != filename || strings.Contains(filename, "..") || strings.ContainsAny(filename, `/\`) {
		return nil, fmt.Errorf("invalid filename %q", filename)
	}
	root, err := os.OpenRoot(snapDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filename)
}

type rootFileCloser struct {
	*os.File
	root *os.Root
}

func (r *rootFileCloser) Close() error {
	ferr := r.File.Close()
	rerr := r.root.Close()
	if ferr != nil {
		return ferr
	}
	return rerr
}

// GetFileStream opens one index or metadata file from a snapshot directory for
// streaming without buffering the entire file in memory.
func (s *DryRunSource) GetFileStream(_, typ, id, ts, filename string) (io.ReadCloser, error) {
	snapDir, err := s.snapshotDir(typ, id, ts)
	if err != nil {
		return nil, err
	}
	if filename == "" || filepath.Base(filename) != filename || strings.Contains(filename, "..") || strings.ContainsAny(filename, `/\`) {
		return nil, fmt.Errorf("invalid filename %q", filename)
	}
	root, err := os.OpenRoot(snapDir)
	if err != nil {
		return nil, err
	}
	f, err := root.Open(filename)
	if err != nil {
		root.Close()
		return nil, err
	}
	return &rootFileCloser{File: f, root: root}, nil
}

// GetChunk opens (decrypting and decompressing) and SHA-256 verifies a chunk
// from the datastore, calling ChunkStore.GetChunkVerified just as the reader
// HTTP handler does.
func (s *DryRunSource) GetChunk(_, digest string) ([]byte, error) {
	digest = NormalizeDigest(digest)
	if !ValidDigest(digest) {
		return nil, fmt.Errorf("invalid chunk digest %q", digest)
	}
	cs, err := s.chunkStore()
	if err != nil {
		return nil, err
	}
	return cs.GetChunkVerified(digest)
}

func (s *DryRunSource) snapshotDir(typ, id, ts string) (string, error) {
	if !validReaderSegment(typ) || !validReaderSegment(id) || !validReaderSegment(ts) {
		return "", fmt.Errorf("invalid path segment")
	}
	snapDir := filepath.Join(s.datastorePath, typ, id, ts)
	if !withinStoreRoot(s.datastorePath, snapDir) {
		return "", fmt.Errorf("invalid path")
	}
	return snapDir, nil
}

func (s *DryRunSource) masterKey() (chunkfmt.MasterKey, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return chunkfmt.MasterKey{}, false, err
	}
	return s.mk, s.hasKey, nil
}

func (s *DryRunSource) chunkStore() (*ChunkStore, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	return s.cs, nil
}

func (s *DryRunSource) loadLocked() error {
	if s.loaded {
		return nil
	}
	cs := NewChunkStore(s.datastorePath)
	if chunkfmt.MasterKeyExists(s.datastorePath) {
		mk, err := chunkfmt.LoadMasterKey(s.datastorePath)
		if err != nil {
			return err
		}
		cs.SetEncryptionKey(mk.EncryptionKey())
		s.mk = mk
		s.hasKey = true
	}
	s.cs = cs
	s.loaded = true
	return nil
}

// validReaderSegment mirrors pkg/api/reader/handlers.go:validSegment.
func validReaderSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '-' || c == '_' || c == '.' || c == ':' || c == '+':
		default:
			return false
		}
	}
	return true
}

func withinStoreRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
