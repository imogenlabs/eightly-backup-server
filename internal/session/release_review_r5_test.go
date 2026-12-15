package session

import (
	"os"
	"path/filepath"
	"testing"
)

// Finding #26.4: ValidateSealedDir must reject symlinks (including a symlinked
// seal.blob) instead of following them via os.ReadFile.
func TestValidateSealedDir_RejectsSymlinkHeader(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside-header.json")
	if err := os.WriteFile(outside, makeValidSealHeaderJSON(t, 1), 0o600); err != nil {
		t.Fatal(err)
	}

	snapDir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(snapDir, SealedHeaderFile)); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(snapDir, "seal-archive-0001.blob"), []byte("archive-1"))
	writeFile(t, filepath.Join(snapDir, SealedIndexFile), []byte("didx"))

	if err := ValidateSealedDir(snapDir); err == nil {
		t.Fatal("ValidateSealedDir accepted a symlinked seal.blob, want error")
	}
}
