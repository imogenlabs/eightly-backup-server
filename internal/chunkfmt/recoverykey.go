package chunkfmt

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// A recovery key is a datastore's master key written out so the owner can keep
// it away from the server. Every chunk, here and in the cloud copy, is
// encrypted with it, so it is the one thing a new server needs, besides the
// bucket, to bring the backups back (EBS-212).

// ErrKeyMismatch is returned when a datastore already holds a different key.
var ErrKeyMismatch = errors.New("this datastore already has a different key")

var recoveryKeyHex = regexp.MustCompile(`(?m)^[ \t]*([0-9a-fA-F]{64})[ \t]*$`)

// FormatRecoveryKey renders a datastore's key as a short text file.
func FormatRecoveryKey(datastore string, mk MasterKey) string {
	return fmt.Sprintf(`Eight.ly Backup Server recovery key
Datastore: %s

%s

Keep this file somewhere other than the backup server. Every backup in this
datastore, and its cloud copy, is encrypted with this key: without it they
cannot be restored. Anyone who has it and the backups can read them.
`, datastore, hex.EncodeToString(mk[:]))
}

// ParseRecoveryKey reads a key from a recovery key file, or from the 64 hex
// characters alone. It refuses any text containing a line equal to the sealing
// recovery key header so a sealing key can never be installed as a datastore key.
func ParseRecoveryKey(text string) (MasterKey, error) {
	var mk MasterKey
	text = normalizeRecoveryText(text)
	if hasSealingHeaderLine(text) {
		return mk, errors.New("this is a sealing recovery key, not a datastore recovery key")
	}
	m := recoveryKeyHex.FindStringSubmatch(text)
	if m == nil {
		return mk, errors.New("no recovery key found: expected 64 hexadecimal characters on a line of their own")
	}
	b, err := hex.DecodeString(strings.ToLower(m[1]))
	if err != nil {
		return mk, fmt.Errorf("read recovery key: %w", err)
	}
	copy(mk[:], b)
	return mk, nil
}

func normalizeRecoveryText(text string) string {
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.ReplaceAll(text, "\r", "\n")
}

func hasSealingHeaderLine(normalized string) bool {
	for _, line := range strings.Split(normalized, "\n") {
		if strings.TrimSpace(strings.TrimPrefix(line, "\xef\xbb\xbf")) == sealRecoveryKeyHeader {
			return true
		}
	}
	return false
}

// LoadMasterKey reads a datastore's existing key without creating one.
func LoadMasterKey(datastorePath string) (MasterKey, error) {
	var mk MasterKey
	data, err := os.ReadFile(filepath.Join(datastorePath, KeyFile))
	if err != nil {
		return mk, err
	}
	if len(data) != len(mk) {
		return mk, fmt.Errorf("corrupt master key: expected %d bytes, got %d", len(mk), len(data))
	}
	copy(mk[:], data)
	return mk, nil
}

// InstallMasterKey gives a datastore the key from a recovery key file. A
// datastore that already has the same key is left as it is; one with a
// different key is refused, because its existing chunks were encrypted with it.
func InstallMasterKey(datastorePath string, mk MasterKey) error {
	have, err := LoadMasterKey(datastorePath)
	switch {
	case err == nil:
		if EqualKeys(have, mk) {
			return nil
		}
		return ErrKeyMismatch
	case !os.IsNotExist(err):
		return err
	}
	err = writeKeyFile(filepath.Join(datastorePath, KeyFile), mk[:])
	if errors.Is(err, errKeyExists) {
		// Made meanwhile: accepted only if it is the same key.
		have, lerr := LoadMasterKey(datastorePath)
		if lerr != nil {
			return lerr
		}
		if !EqualKeys(have, mk) {
			return ErrKeyMismatch
		}
		return nil
	}
	return err
}
