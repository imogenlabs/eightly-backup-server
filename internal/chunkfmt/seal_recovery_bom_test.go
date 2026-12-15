package chunkfmt

import (
	"strings"
	"testing"
)

// A recovery key file opened and saved again in Windows Notepad can start with
// a UTF-8 byte order mark, and its lines can end in CRLF. It is still the
// owner's recovery key and must still open their backups.
func TestParseSealRecoveryKeyAcceptsNotepadSavedFile(t *testing.T) {
	var k SealKey
	for i := range k {
		k[i] = byte(i + 7)
	}
	text := "\xef\xbb\xbf" + strings.ReplaceAll(FormatSealRecoveryKey(k), "\n", "\r\n")
	got, err := ParseSealRecoveryKey(text)
	if err != nil {
		t.Fatalf("ParseSealRecoveryKey(Notepad-saved file): %v", err)
	}
	if got != k {
		t.Fatal("parsed key differs from the key written")
	}
	if _, err := ParseRecoveryKey(text); err == nil {
		t.Fatal("datastore parser accepted a Notepad-saved sealing recovery key file")
	}
}
