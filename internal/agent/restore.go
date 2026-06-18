package agent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type RestoreResult struct {
	Files        int   `json:"files"`
	BytesWritten int64 `json:"bytes_written"`
}

func encodeDynamicIndex(entries []chunkfmt.DynamicEntry) ([]byte, error) {
	var buf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&buf, entries); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Restore downloads a snapshot from the EBS server and reassembles its files
// under dest. backupID + timestamp identify the snapshot; pass an empty
// timestamp to restore the latest.
func Restore(cfg Config, timestamp, dest string, log func(string)) (*RestoreResult, error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	client := newClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)

	if timestamp == "" {
		snaps, err := client.ListSnapshots(cfg.Datastore, "host", id)
		if err != nil {
			return nil, fmt.Errorf("list snapshots: %w", err)
		}
		if len(snaps) == 0 {
			return nil, fmt.Errorf("no snapshots for host/%s", id)
		}
		timestamp = snaps[len(snaps)-1] // latest
	}

	manifest, err := client.GetManifest(cfg.Datastore, "host", id, timestamp)
	if err != nil {
		return nil, fmt.Errorf("get manifest: %w", err)
	}

	result := &RestoreResult{}
	for _, mf := range manifest.Files {
		if !strings.HasSuffix(strings.ToLower(mf.Filename), ".didx") {
			continue
		}
		rel := strings.ReplaceAll(strings.TrimSuffix(mf.Filename, ".didx"), "__", "/")
		didx, err := client.GetFile(cfg.Datastore, "host", id, timestamp, mf.Filename)
		if err != nil {
			return nil, fmt.Errorf("download index %s: %w", mf.Filename, err)
		}
		_, entries, err := chunkfmt.ReadDynamicIndex(bytes.NewReader(didx))
		if err != nil {
			return nil, fmt.Errorf("parse index %s: %w", mf.Filename, err)
		}

		outPath := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return nil, err
		}
		out, err := os.Create(outPath)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			dig := fmt.Sprintf("%x", e.Digest)
			data, derr := client.GetChunk(cfg.Datastore, dig)
			if derr != nil {
				out.Close()
				return nil, fmt.Errorf("download chunk %s for %s: %w", dig[:12], rel, derr)
			}
			n, werr := out.Write(data)
			if werr != nil {
				out.Close()
				return nil, werr
			}
			result.BytesWritten += int64(n)
		}
		out.Close()
		result.Files++
		logf("restored %s", rel)
	}
	return result, nil
}
