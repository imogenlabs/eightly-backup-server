package datastore

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const pathFormatSealed = 3

type BackupGroup struct {
	BackupType string `json:"backup_type"`
	BackupID   string `json:"backup_id"`
	// LastBackup is omitted from JSON when the group has no completed backup
	// (zero time) so clients render an honest "Never" instead of a formatted
	// epoch-zero date.
	LastBackup time.Time `json:"last_backup,omitzero"`
	Size       int64     `json:"size"`
	Count      int       `json:"count"`
	Owner      string    `json:"owner"`
	// Overdue is set by the API when the newest finished backup is older than
	// the stale-backup alert's threshold, so the page and the alert agree.
	Overdue bool `json:"overdue"`
	// Sealed is true when the newest finished backup in this group uses sealed
	// path_format 3: the server cannot list or open its files.
	Sealed bool `json:"sealed,omitempty"`
}

// ListContent lists the backup groups in a datastore. A group's size is the
// data its newest finished backup holds, its count is its finished backups,
// A snapshot still uploading (no index.json yet) is not a backup. Owner is
// left for the API to fill in from the datastore's owner.
func ListContent(datastorePath string) ([]BackupGroup, error) {
	groups, err := ListContentChecked(datastorePath)
	if _, partial := err.(*IncompleteListing); partial {
		return groups, nil
	}
	return groups, err
}

// IncompleteListing is the error ListContentChecked returns beside the groups
// it could list when a backup folder could not be read: the groups in that
// folder are missing from the list, or have no last backup time.
type IncompleteListing struct {
	Path string
	Err  error
}

func (e *IncompleteListing) Error() string {
	return fmt.Sprintf("could not read %s: %v", e.Path, e.Err)
}

func (e *IncompleteListing) Unwrap() error { return e.Err }

// ListContentChecked is ListContent for a caller that keeps the list: when a
// folder could not be read it returns what it could list and an
// *IncompleteListing, so the caller can use the list now but must not keep it.
func ListContentChecked(datastorePath string) ([]BackupGroup, error) {
	var groups []BackupGroup
	var incomplete error

	typeEntries, err := os.ReadDir(datastorePath)
	if err != nil {
		return groups, err
	}

	for _, typeEntry := range typeEntries {
		if !typeEntry.IsDir() {
			continue
		}
		typeName := typeEntry.Name()
		if typeName != "vm" && typeName != "ct" && typeName != "host" {
			continue
		}

		idPath := filepath.Join(datastorePath, typeName)
		idEntries, err := os.ReadDir(idPath)
		if err != nil {
			if incomplete == nil {
				incomplete = &IncompleteListing{Path: idPath, Err: err}
			}
			continue
		}

		for _, idEntry := range idEntries {
			if !idEntry.IsDir() {
				continue
			}
			groupPath := filepath.Join(idPath, idEntry.Name())
			size, count, last, sealed, rerr := scanGroupDir(groupPath)
			if rerr != nil && incomplete == nil {
				incomplete = &IncompleteListing{Path: groupPath, Err: rerr}
			}
			groups = append(groups, BackupGroup{
				BackupType: typeName,
				BackupID:   idEntry.Name(),
				LastBackup: last,
				Size:       size,
				Count:      count,
				Sealed:     sealed,
			})
		}
	}

	return groups, incomplete
}

// statManifest reads a finished backup's index.json for its time; tests
// replace it.
var statManifest = os.Stat

func scanGroupDir(groupPath string) (size int64, count int, last time.Time, sealed bool, err error) {
	var newest string
	var unread error
	err = forEachFinishedSnapshotOf(groupPath, func(snapDir string) {
		count++
		info, serr := statManifest(filepath.Join(snapDir, "index.json"))
		if serr != nil {
			// Seen a moment ago, unreadable now: the group's time is not known.
			if unread == nil {
				unread = serr
			}
			return
		}
		if newest == "" || info.ModTime().After(last) {
			newest, last = snapDir, info.ModTime()
		}
	})
	if newest != "" {
		size = bkp.SnapshotDataSize(newest)
		if m, merr := chunkfmt.ReadManifest(newest); merr == nil && m.PathFormat == pathFormatSealed {
			sealed = true
		}
	}
	if err == nil {
		err = unread
	}
	return size, count, last, sealed, err
}
