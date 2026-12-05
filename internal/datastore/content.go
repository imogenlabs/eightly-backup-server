package datastore

import (
	"os"
	"path/filepath"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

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
}

// ListContent lists the backup groups in a datastore. A group's size is the
// data its newest finished backup holds, its count is its finished backups,
// A snapshot still uploading (no index.json yet) is not a backup. Owner is
// left for the API to fill in from the datastore's owner.
func ListContent(datastorePath string) ([]BackupGroup, error) {
	var groups []BackupGroup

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
			continue
		}

		for _, idEntry := range idEntries {
			if !idEntry.IsDir() {
				continue
			}
			size, count, last := scanGroupDir(filepath.Join(idPath, idEntry.Name()))
			groups = append(groups, BackupGroup{
				BackupType: typeName,
				BackupID:   idEntry.Name(),
				LastBackup: last,
				Size:       size,
				Count:      count,
			})
		}
	}

	return groups, nil
}

// scanGroupDir counts a group's finished backups and returns the newest one's
// finish time (its index.json) and data size.
func scanGroupDir(groupPath string) (size int64, count int, last time.Time) {
	var newest string
	forEachFinishedSnapshotOf(groupPath, func(snapDir string) {
		count++
		info, err := os.Stat(filepath.Join(snapDir, "index.json"))
		if err != nil {
			return
		}
		if newest == "" || info.ModTime().After(last) {
			newest, last = snapDir, info.ModTime()
		}
	})
	if newest != "" {
		size = bkp.SnapshotDataSize(newest)
	}
	return size, count, last
}
