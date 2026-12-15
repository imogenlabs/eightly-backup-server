package syncengine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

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
	manifest, mErr := chunkfmt.ReadManifest(snapDir)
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
	entries, rErr := os.ReadDir(snapDir)
	if rErr != nil {
		return rErr
	}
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
		data, readErr := os.ReadFile(filepath.Join(snapDir, name))
		if readErr != nil {
			return readErr
		}
		if err = pusher.UploadFile(sessionID, action, name, data); err != nil {
			return fmt.Errorf("upload %s: %w", name, err)
		}
	}

	// Upload only the chunks the remote is missing.
	digests, dErr := digestsFromDir(snapDir)
	if dErr != nil {
		return dErr
	}
	missing, err := pusher.CheckChunks(sessionID, digests)
	if err != nil {
		return fmt.Errorf("check chunks: %w", err)
	}
	missingSet := map[string]bool{}
	for _, d := range missing {
		missingSet[d] = true
	}
	for _, dig := range digests {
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
		if err = pusher.UploadChunk(sessionID, dig, data); err != nil {
			return fmt.Errorf("upload chunk %s: %w", dig[:12], err)
		}
		result.ChunksPushed++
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
