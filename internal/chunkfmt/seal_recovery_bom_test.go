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

func TestParseRecoveryKey_MatchesSealingHeaderAsWholeLine(t *testing.T) {
	var mk MasterKey
	for i := range mk {
		mk[i] = byte(i + 11)
	}
	dsText := FormatRecoveryKey("production", mk)

	// An operator note mentioning the sealing header inline must not break
	// parsing an otherwise valid datastore recovery key file.
	withNote := dsText + "\nNote: do not confuse with an " + sealRecoveryKeyHeader + " file.\n"
	got, err := ParseRecoveryKey(withNote)
	if err != nil {
		t.Fatalf("ParseRecoveryKey refused datastore key with inline note: %v", err)
	}
	if got != mk {
		t.Fatal("parsed datastore key differs from expected")
	}

	// A whole line equal to the sealing header (with or without leading BOM /
	// CRLF, even on a later line) must still be refused.
	var sk SealKey
	copy(sk[:], mk[:])
	sealPlain := FormatSealRecoveryKey(sk)
	sealCRLF := strings.ReplaceAll(sealPlain, "\n", "\r\n")
	sealBOM := "\xef\xbb\xbf" + sealCRLF
	laterLine := "comment\r\n" + sealRecoveryKeyHeader + "\r\n" + FormatRecoveryKey("production", mk)
	for name, bad := range map[string]string{
		"plain":     sealPlain,
		"crlf":      sealCRLF,
		"bom+crlf":  sealBOM,
		"laterLine": laterLine,
	} {
		_, err := ParseRecoveryKey(bad)
		if err == nil {
			t.Fatalf("%s: ParseRecoveryKey accepted sealing header line", name)
		}
		if !strings.Contains(err.Error(), "this is a sealing recovery key") {
			t.Fatalf("%s: unexpected error %q", name, err)
		}
	}
}
