package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestKeyFileTakesTheRecoveryKeyOrTheRawKey(t *testing.T) {
	mk, _ := chunkfmt.GenerateMasterKey()
	dir := t.TempDir()
	recovery := filepath.Join(dir, "main-recovery-key.txt")
	raw := filepath.Join(dir, ".ebs-key")
	os.WriteFile(recovery, []byte(chunkfmt.FormatRecoveryKey("main", mk)), 0o600)
	os.WriteFile(raw, mk[:], 0o600)
	for _, p := range []string{recovery, raw} {
		got, err := readKeyFile(p)
		if err != nil || !bytes.Equal(got, mk[:]) {
			t.Fatalf("%s: %v", filepath.Base(p), err)
		}
	}
}
