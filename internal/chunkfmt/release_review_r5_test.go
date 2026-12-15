package chunkfmt

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Finding #14: consistent whitespace, BOM, and line-ending handling across
// ParseRecoveryKey and ParseSealRecoveryKey.
func TestRecoveryKeyParsers_WhitespaceBOMAndLineEndings(t *testing.T) {
	k := testSealKey()
	hexKey := hex.EncodeToString(k[:])

	t.Run("ParseRecoveryKey rejects whitespace-padded or BOM-prefixed sealing header", func(t *testing.T) {
		cases := []string{
			"Eight.ly Backup sealing recovery key \n\n" + hexKey + "\n",
			"\t  Eight.ly Backup sealing recovery key\t\n\n" + hexKey + "\n",
			"note\n\xef\xbb\xbfEight.ly Backup sealing recovery key\n\n" + hexKey + "\n",
			"Eight.ly Backup sealing recovery key \r\r" + hexKey + "\r",
		}
		for i, input := range cases {
			if _, err := ParseRecoveryKey(input); err == nil {
				t.Errorf("case %d: ParseRecoveryKey accepted padded sealing key", i)
			}
		}
	})

	t.Run("ParseSealRecoveryKey accepts CR-only line endings", func(t *testing.T) {
		crOnly := strings.ReplaceAll(FormatSealRecoveryKey(k), "\n", "\r")
		got, err := ParseSealRecoveryKey(crOnly)
		if err != nil {
			t.Fatalf("ParseSealRecoveryKey(CR-only): %v", err)
		}
		if got != k {
			t.Fatalf("CR-only key mismatch: got %x want %x", got, k)
		}
	})

	t.Run("ParseRecoveryKey rejects form-feed around hex line", func(t *testing.T) {
		if _, err := ParseRecoveryKey("\f" + hexKey + "\f"); err == nil {
			t.Fatal("ParseRecoveryKey accepted form-feed padding around hex line")
		}
	})

	t.Run("ParseSealRecoveryKey rejects multiple 64-hex keys", func(t *testing.T) {
		other := k
		other[0] ^= 0xff
		text := sealRecoveryKeyHeader + "\n\n" + hexKey + "\n" + hex.EncodeToString(other[:]) + "\n"
		if _, err := ParseSealRecoveryKey(text); err == nil {
			t.Fatal("ParseSealRecoveryKey accepted file with two 64-hex keys")
		}
	})
}
