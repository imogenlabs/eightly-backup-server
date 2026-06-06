package platform

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// writeFileSync writes content to a fresh file at path with mode perm, fsyncs it,
// and closes it, returning the first error from write, fsync, or close. The
// Close() error is checked deliberately: a discarded close can hide a failed
// flush and silently lose data (CWE-252).
func writeFileSync(path string, content []byte, perm os.FileMode) (retErr error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("create tmp: %w", err)
	}
	defer func() {
		if cerr := f.Close(); retErr == nil && cerr != nil {
			retErr = fmt.Errorf("close tmp: %w", cerr)
		}
	}()
	if _, err := f.Write(content); err != nil {
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync tmp: %w", err)
	}
	return nil
}

func AtomicWriteJSON(path string, data interface{}) error {
	content, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	tmp := path + ".tmp"
	if err := writeFileSync(tmp, content, 0600); err != nil {
		os.Remove(tmp)
		return err
	}

	if _, err := os.Stat(path); err == nil {
		if err := os.Rename(path, path+".bak"); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("backup: %w", err)
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		if _, bakErr := os.Stat(path + ".bak"); bakErr == nil {
			os.Rename(path+".bak", path)
		}
		return fmt.Errorf("rename: %w", err)
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}
