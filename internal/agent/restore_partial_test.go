package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A restore that fails part-way through a file used to leave the first chunks
// on disk as a truncated file (3 MB of a 20 MB big.bin when one chunk was
// damaged). Nothing may be left at the destination, not even the temporary file.
func TestWriteRestoredFileLeavesNothingWhenAChunkFails(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "big.bin")
	entries := []chunkfmt.DynamicEntry{{EndOffset: 3}, {EndOffset: 6}, {EndOffset: 9}}
	calls := 0
	_, err := writeRestoredFile(out, entries, func(string) ([]byte, error) {
		calls++
		if calls == 2 {
			return nil, errors.New("chunk is damaged")
		}
		return []byte("abc"), nil
	})
	if err == nil {
		t.Fatal("want an error when a chunk cannot be fetched")
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 0 {
		t.Fatalf("a failed restore left %d file(s) behind: %v", len(left), left[0].Name())
	}
}

func TestWriteRestoredFileWritesTheWholeFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "notes.txt")
	// An existing file at the path is replaced, never appended to.
	if err := os.WriteFile(out, []byte("old contents that are longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries := []chunkfmt.DynamicEntry{{EndOffset: 3}, {EndOffset: 6}}
	n, err := writeRestoredFile(out, entries, func(string) ([]byte, error) { return []byte("abc"), nil })
	if err != nil || n != 6 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "abcabc" {
		t.Fatalf("restored %q, %v; want abcabc", got, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("want only the restored file, found %d entries", len(left))
	}
}

// A name near the 255-byte limit still restores: the temporary file has a
// short name of its own.
func TestWriteRestoredFileHandlesALongName(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, strings.Repeat("n", 250))
	if _, err := writeRestoredFile(out, []chunkfmt.DynamicEntry{{EndOffset: 3}}, func(string) ([]byte, error) { return []byte("abc"), nil }); err != nil {
		t.Fatalf("a 250-byte name could not be restored: %v", err)
	}
}

// Restoring over a private file keeps it private; a new file never gets more
// than the umask allows.
func TestWriteRestoredFileNeverWidensPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(secret, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	one := []chunkfmt.DynamicEntry{{EndOffset: 3}}
	fetch := func(string) ([]byte, error) { return []byte("new"), nil }
	if _, err := writeRestoredFile(secret, one, fetch); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(secret); fi.Mode().Perm() != 0o600 {
		t.Fatalf("an owner-only file became %v", fi.Mode().Perm())
	}
	fresh := filepath.Join(dir, "fresh.txt")
	if _, err := writeRestoredFile(fresh, one, fetch); err != nil {
		t.Fatal(err)
	}
	// The same mode os.Create gives in this folder (umask, default ACL).
	ref, err := os.Create(filepath.Join(dir, "reference"))
	if err != nil {
		t.Fatal(err)
	}
	ref.Close()
	want, _ := os.Stat(filepath.Join(dir, "reference"))
	if fi, _ := os.Stat(fresh); fi.Mode().Perm() != want.Mode().Perm() {
		t.Fatalf("a new file is %v, want what os.Create gives: %v", fi.Mode().Perm(), want.Mode().Perm())
	}
}

// A symbolic link planted at the restore path is not written through.
func TestWriteRestoredFileDoesNotWriteThroughALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlinks")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "restored")
	if err := os.Symlink(target, out); err != nil {
		t.Fatal(err)
	}
	if _, err := writeRestoredFile(out, []chunkfmt.DynamicEntry{{EndOffset: 3}}, func(string) ([]byte, error) { return []byte("new"), nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Fatalf("the restore wrote through a link: %q", got)
	}
}
