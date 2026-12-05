package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// EnsureDirectories prepares persistent storage before server services start.
// Existing directories keep their permissions and contents.
func EnsureDirectories() error {
	for _, dir := range []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Clean(basePath), 0750},
		{certificateDir(), 0755},
	} {
		if err := os.MkdirAll(dir.path, dir.mode); err != nil {
			return fmt.Errorf("create directory %s: %w", dir.path, err)
		}
	}
	return nil
}
