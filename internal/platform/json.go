package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrNoStore is returned by ReadJSONWithRecovery when neither the live path nor
// any recovery sidecar (.bak/.tmp) exists. Callers treat this as a genuine
// first-run empty store. It is deliberately distinct from a corruption error so
// loaders never silently re-initialize empty over a store that is merely damaged.
var ErrNoStore = errors.New("no store file or recoverable backup")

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

// ReadJSONWithRecovery returns the freshest valid JSON content for a store,
// recovering from a crash that struck mid-rename inside AtomicWriteJSON.
//
// AtomicWriteJSON renames live -> .bak, then .tmp -> live. A crash in that window
// leaves the live path absent while a good copy survives in .bak (and possibly an
// in-progress copy in .tmp). A naive loader that reads only the live path then
// treats ENOENT as "init empty" loses the config — and the next save overwrites
// .bak, destroying the last good copy (EBS-114).
//
// Recovery order (newest-known-good first): live -> .bak -> .tmp. The first
// candidate that exists AND parses as JSON wins; if it was a sidecar, it is
// promoted to the live path via AtomicWriteJSON so the next save no longer
// stands on a missing live file. Returns:
//   - (content, nil)        a valid candidate was found (and promoted if needed)
//   - (nil, ErrNoStore)     no live/.bak/.tmp file exists at all (genuine first run)
//   - (nil, err)            candidates exist but none parse (corrupt; fail loud,
//     do NOT silently re-init empty over a damaged store)
func ReadJSONWithRecovery(path string) ([]byte, error) {
	candidates := []string{path, path + ".bak", path + ".tmp"}

	sawAny := false    // at least one candidate file existed on disk
	var firstErr error // first parse/read error, surfaced if nothing recovers
	for i, cand := range candidates {
		data, err := os.ReadFile(cand)
		if err != nil {
			if !os.IsNotExist(err) && firstErr == nil {
				firstErr = fmt.Errorf("read %s: %w", cand, err)
			}
			continue
		}
		sawAny = true
		// An empty file is a valid empty store only when it is the live path.
		// An empty sidecar is a torn write — skip it and keep recovering.
		if len(data) == 0 {
			if i == 0 {
				return data, nil
			}
			continue
		}
		if !json.Valid(data) {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s is not valid JSON", cand)
			}
			continue
		}
		// Recovered from a sidecar — promote it to the live path so the next save
		// does not overwrite the surviving backup and lose this good copy.
		if i > 0 {
			var parsed json.RawMessage
			if err := json.Unmarshal(data, &parsed); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("unmarshal %s: %w", cand, err)
				}
				continue
			}
			if err := AtomicWriteJSON(path, parsed); err != nil {
				return nil, fmt.Errorf("promote recovered %s: %w", cand, err)
			}
		}
		return data, nil
	}

	if !sawAny {
		return nil, ErrNoStore
	}
	if firstErr != nil {
		return nil, firstErr
	}
	// Every candidate that existed was an empty sidecar; nothing to restore.
	return nil, ErrNoStore
}
