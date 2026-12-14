package chunkfmt

import (
	"encoding/hex"
	"strings"
	"testing"
)

// TestRecoveryKeyFormatAndParseVector prints the exact FormatRecoveryKey output
// for a fixed key so the dashboard's TypeScript parser test can assert it
// produces the identical 32 key bytes.
func TestRecoveryKeyFormatAndParseVector(t *testing.T) {
	var fixed MasterKey
	for i := range fixed {
		fixed[i] = byte(i*7 + 3)
	}
	wantHex := hex.EncodeToString(fixed[:])

	formatted := FormatRecoveryKey("production", fixed)
	t.Logf("FormatRecoveryKey vector:\n%s\nExpected hex: %s", formatted, wantHex)

	got, err := ParseRecoveryKey(formatted)
	if err != nil {
		t.Fatalf("ParseRecoveryKey(formatted): %v", err)
	}
	if !EqualKeys(got, fixed) {
		t.Fatalf("parsed key %x != fixed %x", got, fixed)
	}

	// CRLF line endings must also parse identically.
	crlf := strings.ReplaceAll(formatted, "\n", "\r\n")
	gotCRLF, err := ParseRecoveryKey(crlf)
	if err != nil {
		t.Fatalf("ParseRecoveryKey(CRLF): %v", err)
	}
	if !EqualKeys(gotCRLF, fixed) {
		t.Fatalf("CRLF parsed key %x != fixed %x", gotCRLF, fixed)
	}

	// Bare uppercase hex with surrounding spaces must parse identically.
	gotBare, err := ParseRecoveryKey("  " + strings.ToUpper(wantHex) + "  \n")
	if err != nil {
		t.Fatalf("ParseRecoveryKey(bare): %v", err)
	}
	if !EqualKeys(gotBare, fixed) {
		t.Fatalf("bare parsed key %x != fixed %x", gotBare, fixed)
	}

	// Invalid inputs must be rejected.
	for _, bad := range []string{
		"",
		"not a key",
		wantHex[:63],
		wantHex + "a",
		"key: " + wantHex,
		strings.Repeat("zz", 32),
	} {
		if _, err := ParseRecoveryKey(bad); err == nil {
			t.Errorf("ParseRecoveryKey(%q) succeeded, want error", bad)
		}
	}
}
