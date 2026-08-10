package datastore

import (
	"os"
	"path/filepath"
	"time"
)

type BackupGroup struct {
	BackupType string    `json:"backup_type"`
	BackupID   string    `json:"backup_id"`
	// LastBackup is omitted from JSON when the group has no completed backup
	// (zero time) so clients render an honest "Never" instead of a formatted
	// epoch-zero date.
	LastBackup time.Time `json:"last_backup,omitzero"`
	Size       int64     `json:"size"`
	Count      int       `json:"count"`
	Owner      string    `json:"owner"`
}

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
			groupPath := filepath.Join(idPath, idEntry.Name())
			size, count, lastMod := scanGroupDir(groupPath)

			groups = append(groups, BackupGroup{
				BackupType: typeName,
				BackupID:   idEntry.Name(),
				LastBackup: lastMod,
				Size:       size,
				Count:      count,
				Owner:      "root",
			})
		}
	}

	return groups, nil
}

func scanGroupDir(groupPath string) (totalSize int64, snapCount int, lastMod time.Time) {
	entries, err := os.ReadDir(groupPath)
	if err != nil {
		return 0, 0, time.Time{}
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		snapCount++
		snapPath := filepath.Join(groupPath, entry.Name())
		dirSize, dirMod := walkDirStats(snapPath)
		totalSize += dirSize
		if dirMod.After(lastMod) {
			lastMod = dirMod
		}
	}
	return
}

func walkDirStats(dir string) (totalSize int64, latestMod time.Time) {
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		totalSize += info.Size()
		if info.ModTime().After(latestMod) {
			latestMod = info.ModTime()
		}
		return nil
	})
	return
}
