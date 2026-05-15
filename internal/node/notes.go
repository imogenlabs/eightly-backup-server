package node

import (
	"os"
	"path/filepath"
	"strings"
)

const notesPath = "/var/lib/eightly-backup/notes.txt"

func GetNotes() (string, error) {
	data, err := os.ReadFile(notesPath)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func SaveNotes(content string) error {
	if err := os.MkdirAll(filepath.Dir(notesPath), 0755); err != nil {
		return err
	}
	content = strings.TrimRight(content, "\n") + "\n"
	return os.WriteFile(notesPath, []byte(content), 0644)
}
