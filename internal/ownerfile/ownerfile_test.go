package ownerfile

import (
	"os"
	"path/filepath"
	"testing"
)

// Check refuses a file nobody restricted, and passes it once Restrict has run,
// so the tests that rely on Check can fail.
func TestRestrictMakesAFileOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Set the mode itself: with a umask of 077 the file would start at 0600.
	if err := f.Chmod(0o644); err != nil {
		t.Fatal(err)
	}
	if err := Check(p); err == nil {
		t.Fatal("Check passed a file that was never restricted")
	}
	if err := Restrict(f); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("still writable by its owner"); err != nil {
		t.Fatal(err)
	}
	if err := Check(p); err != nil {
		t.Fatal(err)
	}
}
