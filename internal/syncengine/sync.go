package syncengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// RemotePuller is the read surface the engine needs from a remote EBS. The
// concrete *Client satisfies it; tests use a fake.
type RemotePuller interface {
	ListGroups(datastore string) ([]Group, error)
	ListSnapshots(datastore, typ, id string) ([]string, error)
	GetManifest(datastore, typ, id, ts string) (*chunkfmt.Manifest, error)
	GetFile(datastore, typ, id, ts, filename string) ([]byte, error)
	GetChunk(datastore, digest string) ([]byte, error)
	GetChunkRaw(datastore, digest string) ([]byte, error)
}

type SyncResult struct {
	SnapshotsPulled  int      `json:"snapshots_pulled"`
	SnapshotsPushed  int      `json:"snapshots_pushed"`
	SnapshotsSkipped int      `json:"snapshots_skipped"`
	ChunksPulled     int      `json:"chunks_pulled"`
	ChunksPushed     int      `json:"chunks_pushed"`
	ChunksSkipped    int      `json:"chunks_skipped"`
	Errors           []string `json:"errors"`
}

// RunSync pulls every snapshot from remoteDatastore that is not already present
// in the local datastore at localPath. Chunks already in the local content store
// are not re-downloaded. A snapshot is built in a temp dir and atomically moved
// into place only on success, so a failed pull never leaves a partial snapshot.
func RunSync(localPath string, puller RemotePuller, remoteDatastore string, onProgress func(cur, total int, stage string)) (*SyncResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "listing remote snapshots")

	cs := bkp.NewChunkStore(localPath)
	if !cs.IsInitialized() {
		if err := cs.Init(); err != nil {
			return nil, fmt.Errorf("init local chunk store: %w", err)
		}
	}

	groups, err := puller.ListGroups(remoteDatastore)
	if err != nil {
		return nil, fmt.Errorf("list remote groups: %w", err)
	}

	// Build the work list (group, timestamp) so progress is determinate.
	type snap struct{ typ, id, ts string }
	var work []snap
	for _, g := range groups {
		timestamps, err := puller.ListSnapshots(remoteDatastore, g.BackupType, g.BackupID)
		if err != nil {
			return nil, fmt.Errorf("list snapshots for %s/%s: %w", g.BackupType, g.BackupID, err)
		}
		for _, ts := range timestamps {
			work = append(work, snap{g.BackupType, g.BackupID, ts})
		}
	}

	result := &SyncResult{}
	total := len(work)
	report(0, total, "syncing snapshots")
	for i, s := range work {
		stage := fmt.Sprintf("%s/%s @ %s", s.typ, s.id, s.ts)
		localSnapDir := filepath.Join(localPath, s.typ, s.id, s.ts)
		if _, err := os.Stat(filepath.Join(localSnapDir, "index.json")); err == nil {
			result.SnapshotsSkipped++
			report(i+1, total, stage)
			continue
		}
		if err := pullSnapshot(localPath, cs, puller, remoteDatastore, s.typ, s.id, s.ts, result); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", stage, err))
		} else {
			result.SnapshotsPulled++
		}
		report(i+1, total, stage)
	}
	return result, nil
}

// pullSnapshot downloads one snapshot into a temp dir, verifies each file
// against the manifest, pulls any missing chunks, then atomically moves the
// snapshot into place. On any error the temp dir is removed.
func pullSnapshot(localPath string, cs *bkp.ChunkStore, puller RemotePuller, remoteDatastore, typ, id, ts string, result *SyncResult) error {
	groupDir := filepath.Join(localPath, typ, id)
	if err := os.MkdirAll(groupDir, 0o755); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(groupDir, ".synctmp-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(tmpDir)
		}
	}()

	manifest, err := puller.GetManifest(remoteDatastore, typ, id, ts)
	if err != nil {
		return fmt.Errorf("fetch manifest: %w", err)
	}

	// Download every file referenced by the manifest, verifying its checksum.
	for _, f := range manifest.Files {
		data, err := puller.GetFile(remoteDatastore, typ, id, ts, f.Filename)
		if err != nil {
			return fmt.Errorf("download %s: %w", f.Filename, err)
		}
		if f.CSum != "" {
			sum := sha256.Sum256(data)
			if got := hex.EncodeToString(sum[:]); got != f.CSum {
				return fmt.Errorf("checksum mismatch on %s (expected %s, got %s)", f.Filename, f.CSum[:12], got[:12])
			}
		}
		if err := os.WriteFile(filepath.Join(tmpDir, filepath.Base(f.Filename)), data, 0o644); err != nil {
			return err
		}
	}

	// Pull every referenced chunk that isn't already in the local store.
	// Encrypted snapshots are copied as raw on-disk bytes (the digest is over
	// the plaintext, so we can't recompute it from ciphertext — store verbatim).
	digests, err := digestsFromDir(tmpDir)
	if err != nil {
		return err
	}
	for _, dig := range digests {
		if cs.HasChunk(dig) {
			result.ChunksSkipped++
			continue
		}
		if manifest.Encrypted {
			data, err := puller.GetChunkRaw(remoteDatastore, dig)
			if err != nil {
				return fmt.Errorf("download chunk %s: %w", dig[:12], err)
			}
			if _, err := cs.PutChunkRaw(dig, data); err != nil {
				return fmt.Errorf("store chunk %s: %w", dig[:12], err)
			}
		} else {
			data, err := puller.GetChunk(remoteDatastore, dig)
			if err != nil {
				return fmt.Errorf("download chunk %s: %w", dig[:12], err)
			}
			if _, err := cs.PutChunk(dig, data); err != nil {
				return fmt.Errorf("store chunk %s: %w", dig[:12], err)
			}
		}
		result.ChunksPulled++
	}

	if err := chunkfmt.WriteManifest(tmpDir, manifest); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}

	// Atomic publish.
	finalDir := filepath.Join(localPath, typ, id, ts)
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return fmt.Errorf("publish snapshot: %w", err)
	}
	committed = true
	return nil
}

// digestsFromDir reads every .fidx/.didx in dir and returns the hex digests of
// the chunks they reference.
func digestsFromDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	add := func(d [32]byte) {
		h := hex.EncodeToString(d[:])
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		switch {
		case strings.HasSuffix(name, ".fidx"):
			_, digs, err := bkp.ReadFixedIndex(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", e.Name(), err)
			}
			for _, d := range digs {
				add(d)
			}
		case strings.HasSuffix(name, ".didx"):
			entries, err := chunkfmt.ParseDynamicIndex(data) // EOS-2453: both layouts
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", e.Name(), err)
			}
			for _, en := range entries {
				add(en.Digest)
			}
		}
	}
	return out, nil
}

// FailedSnapshots turns the per-snapshot errors an engine reports alongside a
// nil error into one error, so a run that lost snapshots is not shown as done.
func FailedSnapshots(errs []string) error {
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%d snapshot(s) failed: %s", len(errs), strings.Join(errs, "; "))
}
