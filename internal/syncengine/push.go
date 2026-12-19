package syncengine

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

// streamingPusher is optionally implemented by RemotePusher implementations
// (including *Client) to stream arbitrarily large index/blob files directly
// from disk without buffering them in memory (EBS-248).
type streamingPusher interface {
	UploadFileReader(sessionID, action, filename string, r io.Reader, size int64) error
}

// pushCheckBatchSize bounds how many chunk digests each /check-chunks request
// carries during sync push (per-request bound, no cap on total chunks).
const pushCheckBatchSize = 4096

// RemotePusher is the upload surface the push engine needs. The concrete
// *Client satisfies it; tests use a fake.
type RemotePusher interface {
	ListSnapshots(datastore, typ, id string) ([]string, error) // to skip snapshots the remote already has
	CreateSession(datastore, typ, id, backupTime string, pathFormat int) (string, error)
	CheckChunks(sessionID string, digests []string) ([]string, error)
	UploadChunk(sessionID, digest string, data []byte) error
	UploadFile(sessionID, action, filename string, data []byte) error
	FinishSession(sessionID string) error
	CancelSession(sessionID string) error
}

// RunPush replicates every local snapshot that the remote datastore is missing,
// uploading only the chunks the remote doesn't already have (dedup). On any
// per-snapshot failure the remote session is cancelled so no half-written
// snapshot is left behind.
func RunPush(localPath string, pusher RemotePusher, remoteDatastore string, onProgress func(cur, total int, stage string)) (*SyncResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "scanning local snapshots")

	cs, err := bkp.NewEncryptedChunkStore(localPath)
	if err != nil {
		return nil, fmt.Errorf("open local chunk store: %w", err)
	}
	if !cs.IsInitialized() {
		return nil, fmt.Errorf("local chunk store not initialized at %s", localPath)
	}

	groups, err := ds.ListContent(localPath)
	if err != nil {
		return nil, fmt.Errorf("list local groups: %w", err)
	}

	type snap struct{ typ, id, ts string }
	var work []snap
	for _, g := range groups {
		groupDir := filepath.Join(localPath, g.BackupType, g.BackupID)
		entries, err := os.ReadDir(groupDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			// Skip in-flight upload directories that do not have a finished
			// manifest yet so we never push a partial sealed backup as format 0.
			if _, err := os.Stat(filepath.Join(groupDir, e.Name(), "index.json")); err != nil {
				continue
			}
			work = append(work, snap{g.BackupType, g.BackupID, e.Name()})
		}
	}

	result := &SyncResult{}
	total := len(work)
	report(0, total, "pushing snapshots")
	for i, s := range work {
		stage := fmt.Sprintf("%s/%s @ %s", s.typ, s.id, s.ts)
		remoteTimes, err := pusher.ListSnapshots(remoteDatastore, s.typ, s.id)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: list remote: %v", stage, err))
			report(i+1, total, stage)
			continue
		}
		if contains(remoteTimes, s.ts) {
			result.SnapshotsSkipped++
			report(i+1, total, stage)
			continue
		}
		if err := pushSnapshot(localPath, cs, pusher, remoteDatastore, s.typ, s.id, s.ts, result); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", stage, err))
		} else {
			result.SnapshotsPushed++
		}
		report(i+1, total, stage)
	}
	return result, nil
}

func pushSnapshot(localPath string, cs *bkp.ChunkStore, pusher RemotePusher, remoteDatastore, typ, id, ts string, result *SyncResult) (err error) {
	snapDir := filepath.Join(localPath, typ, id, ts)
	manifest, _, mErr := chunkfmt.StreamManifest(snapDir, nil)
	if mErr != nil {
		return fmt.Errorf("read manifest: %w", mErr)
	}
	backupTime := ts
	if !manifest.BackupTime.IsZero() {
		backupTime = manifest.BackupTime.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	pathFormat := manifest.PathFormat

	sessionID, err := pusher.CreateSession(remoteDatastore, typ, id, backupTime, pathFormat)
	if err != nil {
		return fmt.Errorf("create remote session: %w", err)
	}
	// Cancel the remote session if anything below fails, so the remote is left
	// with no half-written snapshot.
	defer func() {
		if err != nil {
			_ = pusher.CancelSession(sessionID)
		}
	}()

	// Upload index/blob files (the manifest is rebuilt by the remote on finish).
	sp, canStream := pusher.(streamingPusher)
	d, rErr := os.Open(snapDir)
	if rErr != nil {
		return rErr
	}
	for {
		entries, derr := d.ReadDir(4096)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			lower := strings.ToLower(name)
			var action string
			switch {
			case strings.HasSuffix(lower, ".fidx"):
				action = "fixed-index"
			case strings.HasSuffix(lower, ".didx"):
				action = "dynamic-index"
			case strings.HasSuffix(lower, ".blob"):
				action = "blob"
			default:
				continue // index.json and anything else: skip
			}
			fullPath := filepath.Join(snapDir, name)
			if canStream {
				f, oerr := os.Open(fullPath)
				if oerr != nil {
					d.Close()
					return oerr
				}
				info, serr := f.Stat()
				if serr != nil {
					f.Close()
					d.Close()
					return serr
				}
				err = sp.UploadFileReader(sessionID, action, name, f, info.Size())
				f.Close()
				if err != nil {
					d.Close()
					return fmt.Errorf("upload %s: %w", name, err)
				}
				continue
			}
			data, readErr := os.ReadFile(fullPath)
			if readErr != nil {
				d.Close()
				return readErr
			}
			if err = pusher.UploadFile(sessionID, action, name, data); err != nil {
				d.Close()
				return fmt.Errorf("upload %s: %w", name, err)
			}
		}
		if derr == io.EOF {
			break
		}
		if derr != nil {
			d.Close()
			return derr
		}
	}
	d.Close()

	// Stream chunk digests in fixed batches and upload only what the remote is missing.
	seen := map[[32]byte]struct{}{}
	batch := make([]string, 0, pushCheckBatchSize)
	flushBatch := func() error {
		if len(batch) == 0 {
			return nil
		}
		missing, cerr := pusher.CheckChunks(sessionID, batch)
		if cerr != nil {
			return fmt.Errorf("check chunks: %w", cerr)
		}
		missingSet := make(map[string]bool, len(missing))
		for _, m := range missing {
			missingSet[m] = true
		}
		for _, dig := range batch {
			if !missingSet[dig] {
				result.ChunksSkipped++
				continue
			}
			// The on-disk bytes are sealed with this datastore's key, which the
			// remote does not have. Send zstd(plaintext) and let the remote verify
			// the digest and seal it with its own key.
			plain, cErr := cs.GetChunkVerified(dig)
			if cErr != nil {
				return fmt.Errorf("read local chunk %s: %w", dig[:12], cErr)
			}
			data, cErr := chunkfmt.CompressChunk(plain)
			if cErr != nil {
				return fmt.Errorf("compress chunk %s: %w", dig[:12], cErr)
			}
			if uerr := pusher.UploadChunk(sessionID, dig, data); uerr != nil {
				return fmt.Errorf("upload chunk %s: %w", dig[:12], uerr)
			}
			result.ChunksPushed++
		}
		batch = batch[:0]
		return nil
	}

	if err = bkp.StreamSnapshotDigests(snapDir, func(dig string) error {
		var key [32]byte
		if b, derr := hex.DecodeString(dig); derr == nil && len(b) == 32 {
			copy(key[:], b)
		}
		if _, dup := seen[key]; dup {
			return nil
		}
		seen[key] = struct{}{}
		batch = append(batch, dig)
		if len(batch) >= pushCheckBatchSize {
			return flushBatch()
		}
		return nil
	}); err != nil {
		return err
	}
	if err = flushBatch(); err != nil {
		return err
	}

	if err = pusher.FinishSession(sessionID); err != nil {
		return fmt.Errorf("finish remote session: %w", err)
	}
	return nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
