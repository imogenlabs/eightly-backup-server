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

// List opens a sealed backup (path_format 3 or 4) with the caller's sealing
// password or recovery key and returns every file in the backup, sorted by
// path. For very large backups, prefer ListStream to avoid buffering all file
// entries in memory.
func List(cfg Config, timestamp string) ([]SealedFileEntry, error) {
	var out []SealedFileEntry
	if err := ListStream(cfg, timestamp, func(e SealedFileEntry) error {
		out = append(out, e)
		return nil
	}); err != nil {
		return nil, err
	}
	if out == nil {
		out = []SealedFileEntry{}
	}
	return out, nil
}

// ListStream opens a sealed backup (path_format 3 or 4) with the caller's
// sealing password or recovery key and streams every file entry in sorted path
// order to emit. On an unsealed backup it refuses and directs the owner to the
// dashboard's file list; without a key source it returns ErrSealKeyRequired.
func ListStream(cfg Config, timestamp string, emit func(SealedFileEntry) error) error {
	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	c := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	manifest, ts, err := resolveSnapshotManifestForSealed(c, cfg.Datastore, "host", id, timestamp, true)
	if err != nil {
		return err
	}

	if !chunkfmt.IsSealedPathFormat(manifest.PathFormat) {
		for _, mf := range manifest.Files {
			if chunkfmt.IsSealedLayoutName(mf.Filename) {
				return fmt.Errorf("refusing to list: manifest contains sealed backup file %q under path format %d", mf.Filename, manifest.PathFormat)
			}
		}
		if hasSealKeySource(cfg) {
			return unsealedBackupWithKeyErr(cfg, "list")
		}
		return errors.New("this backup is not sealed; use the dashboard's file list")
	}

	if !hasSealKeySource(cfg) {
		return ErrSealKeyRequired
	}

	if manifest.PathFormat == chunkfmt.PathFormatSealedStream {
		return listSealedStream(c, cfg, "host", id, ts, manifest, emit)
	}

	opened, err := openSealedBackup(c, cfg, "host", id, ts, manifest)
	if err != nil {
		return err
	}

	// Run the same restore-plan validation so a tampered archive is refused on list too.
	allFiles := make([]restoreFile, len(opened.archive.Files))
	for i, f := range opened.archive.Files {
		allFiles[i] = restoreFile{rel: f.Path}
	}
	if _, err := planRestore(allFiles, opened.meta, runtime.GOOS != "windows"); err != nil {
		return fmt.Errorf("refusing to list: %w", err)
	}

	sorted := sortedSealedFiles(opened.archive.Files)
	for _, f := range sorted {
		if emit != nil {
			if err := emit(SealedFileEntry{Path: f.Path, Size: f.Size}); err != nil {
				return err
			}
		}
	}
	return nil
}
