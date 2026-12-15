package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// A password file saved in Windows Notepad can start with a UTF-8 byte order
// mark. Nobody types that mark, so it must not become part of the password, or
// the same password typed at a prompt would make a different key.
func TestLoadSealPasswordIgnoresByteOrderMark(t *testing.T) {
	t.Setenv(sealPasswordEnv, "")
	p := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(p, []byte("\xef\xbb\xbfcorrect horse battery\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadSealPassword(Config{SealPasswordFile: p})
	if err != nil {
		t.Fatalf("loadSealPassword: %v", err)
	}
	if got != "correct horse battery" {
		t.Fatalf("password = %q, want %q", got, "correct horse battery")
	}
}
