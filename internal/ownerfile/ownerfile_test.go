package ownerfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Check refuses a file made the ordinary way, so the tests that rely on Check
// can fail.
func TestCheckRefusesAnOrdinaryFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "plain")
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
		t.Fatal("Check passed a file made the ordinary way")
	}
}

// A file from CreateNew is owner-only from the start, writable by its owner,
// and CreateNew never opens a file that is already there.
func TestCreateNewMakesAnOwnerOnlyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	f, err := CreateNew(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := Check(p); err != nil {
		t.Fatalf("checked before anything was written: %v", err)
	}
	if _, err := f.WriteString("still writable by its owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateNew(p); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second CreateNew of the same name: err = %v, want it to exist", err)
	}
}

func TestCreateTempMakesAnOwnerOnlyFileInTheFolder(t *testing.T) {
	dir := t.TempDir()
	f, err := CreateTemp(dir, ".tok-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if filepath.Dir(f.Name()) != dir || !strings.HasPrefix(filepath.Base(f.Name()), ".tok-") {
		t.Fatalf("made %s", f.Name())
	}
	if err := Check(f.Name()); err != nil {
		t.Fatal(err)
	}
}
