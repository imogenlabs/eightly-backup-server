package chunkfmt

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const sealRecoveryKeyHeader = "Eight.ly Backup sealing recovery key"

// FormatSealRecoveryKey renders a sealing key as a plain text recovery file
// whose first line identifies it as a sealing recovery key.
func FormatSealRecoveryKey(k SealKey) string {
	return fmt.Sprintf(`%s

%s

Keep this file somewhere safe and separate from the backup server.
It restores your sealed backups without the password. Anyone who has
this key and your backups can read them.
`, sealRecoveryKeyHeader, hex.EncodeToString(k[:]))
}

// ParseSealRecoveryKey parses a sealing recovery key file. It requires the
// exact first line "Eight.ly Backup sealing recovery key" so a datastore key
// or bare hex string is never accepted as a sealing key.
func ParseSealRecoveryKey(text string) (SealKey, error) {
	var k SealKey
	// Windows Notepad may save the file with a UTF-8 byte order mark.
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	firstLine, _, _ := strings.Cut(text, "\n")
	if strings.TrimSuffix(firstLine, "\r") != sealRecoveryKeyHeader {
		return k, errors.New("not a sealing recovery key file: missing expected first line")
	}
	matches := recoveryKeyHex.FindAllStringSubmatch(text, 2)
	if len(matches) == 0 {
		return k, errors.New("no sealing recovery key found: expected 64 hexadecimal characters on a line of their own")
	}
	if len(matches) > 1 {
		return k, errors.New("multiple keys found in sealing recovery key file")
	}
	b, err := hex.DecodeString(strings.ToLower(matches[0][1]))
	if err != nil {
		return k, fmt.Errorf("read sealing recovery key: %w", err)
	}
	copy(k[:], b)
	return k, nil
}
