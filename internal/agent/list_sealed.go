package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"unicode/utf8"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// SealedFileEntry is one file entry returned by List for a sealed backup.
// Path holds the raw path bytes in Go. When marshaled to JSON, a path that is
// not valid UTF-8 is written as base64 in PathB beside an empty Path, matching
// the sealed archive format.
type SealedFileEntry struct {
	Path  string `json:"path"`
	PathB []byte `json:"path_b,omitempty"`
	Size  int64  `json:"size"`
}

func (e SealedFileEntry) MarshalJSON() ([]byte, error) {
	type wire SealedFileEntry
	w := wire(e)
	if w.Path != "" && !utf8.ValidString(w.Path) {
		w.PathB = []byte(w.Path)
		w.Path = ""
	}
	return json.Marshal(w)
}

// List opens a sealed backup (path_format 3) with the caller's sealing password
// or recovery key and returns every file in the backup, sorted by path.
// On an unsealed backup it refuses and directs the owner to the dashboard's
// file list; on a sealed backup without a key source it returns ErrSealKeyRequired.
func List(cfg Config, timestamp string) ([]SealedFileEntry, error) {
	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	c := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	manifest, ts, err := resolveSnapshotManifest(c, cfg.Datastore, "host", id, timestamp)
	if err != nil {
		return nil, err
	}

	if manifest.PathFormat != chunkfmt.PathFormatSealed {
		for _, mf := range manifest.Files {
			if chunkfmt.IsSealedLayoutName(mf.Filename) {
				return nil, fmt.Errorf("refusing to list: manifest contains sealed backup file %q under path format %d", mf.Filename, manifest.PathFormat)
			}
		}
		if hasSealKeySource(cfg) {
			return nil, unsealedBackupWithKeyErr(cfg, "list")
		}
		return nil, errors.New("this backup is not sealed; use the dashboard's file list")
	}

	if !hasSealKeySource(cfg) {
		return nil, ErrSealKeyRequired
	}

	opened, err := openSealedBackup(c, cfg, "host", id, ts, manifest)
	if err != nil {
		return nil, err
	}

	// Run the same restore-plan validation so a tampered archive is refused on list too.
	allFiles := make([]restoreFile, len(opened.archive.Files))
	for i, f := range opened.archive.Files {
		allFiles[i] = restoreFile{rel: f.Path}
	}
	if _, err := planRestore(allFiles, opened.meta, runtime.GOOS != "windows"); err != nil {
		return nil, fmt.Errorf("refusing to list: %w", err)
	}

	sorted := sortedSealedFiles(opened.archive.Files)
	out := make([]SealedFileEntry, len(sorted))
	for i, f := range sorted {
		out[i] = SealedFileEntry{Path: f.Path, Size: f.Size}
	}
	return out, nil
}
