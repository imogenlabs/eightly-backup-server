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

// openTestRoot opens dir as the restore folder.
func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func abc(string) ([]byte, error) { return []byte("abc"), nil }

// A restore that fails part-way through a file used to leave the first chunks
// on disk as a truncated file. Nothing may be left, not even the temporary file.
func TestWriteRestoredFileLeavesNothingWhenAChunkFails(t *testing.T) {
	dir := t.TempDir()
	entries := []chunkfmt.DynamicEntry{{EndOffset: 3}, {EndOffset: 6}, {EndOffset: 9}}
	calls := 0
	_, err := writeRestoredFile(openTestRoot(t, dir), "big.bin", entries, func(string) ([]byte, error) {
		calls++
		if calls == 2 {
			return nil, errors.New("chunk is damaged")
		}
		return []byte("abc"), nil
	}, nil, metaPolicy{}, false, &RestoreResult{})
	if err == nil {
		t.Fatal("want an error when a chunk cannot be fetched")
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("a failed restore left %d file(s) behind", len(left))
	}
}

// With -overwrite a failed download leaves the old file whole, and a
// successful one replaces it with a new file, so another hard link to the old
// one (perhaps outside the restore folder) is never changed.
func TestOverwriteKeepsTheOldFileUntilTheNewOneIsComplete(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(out, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Link(out, outside); err != nil {
		t.Skip("hard links not available here")
	}
	root := openTestRoot(t, dir)
	two := []chunkfmt.DynamicEntry{{EndOffset: 3}, {EndOffset: 6}}
	keptMeta := &metaEntry{Path: "notes.txt", Kind: kindFile, Mode: u32(0o644)}
	pol := metaPolicy{perms: runtime.GOOS != "windows"}
	if runtime.GOOS == "windows" {
		keptMeta.Mode = nil
		t.Skip("on Windows no mode is kept, so -overwrite writes in place")
	}
	_, err := writeRestoredFile(root, "notes.txt", two, func(d string) ([]byte, error) { return nil, errors.New("gone") }, keptMeta, pol, true, &RestoreResult{})
	if err == nil {
		t.Fatal("want an error")
	}
	if got, _ := os.ReadFile(out); string(got) != "old" {
		t.Fatalf("a failed overwrite changed the file: %q", got)
	}
	if _, err := writeRestoredFile(root, "notes.txt", two, abc, keptMeta, pol, true, &RestoreResult{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != "abcabc" {
		t.Fatalf("restored %q", got)
	}
	if got, _ := os.ReadFile(outside); string(got) != "old" {
		t.Fatalf("a hard link outside the restore folder changed: %q", got)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("temporary file left behind: %d entries", len(left))
	}
}

// Without -overwrite a file that appears after the check is never replaced.
func TestPublishNeverReplacesWithoutOverwrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "late.txt"), []byte("theirs"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := writeRestoredFile(openTestRoot(t, dir), "late.txt", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, false, &RestoreResult{})
	if err == nil {
		t.Fatal("want an error: something is already at the name")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "late.txt")); string(got) != "theirs" {
		t.Fatalf("the file was replaced: %q", got)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("temporary file left behind: %d entries", len(left))
	}
}

// A name near the 255-byte limit still restores: the temporary file has a
// short name of its own.
func TestWriteRestoredFileHandlesALongName(t *testing.T) {
	dir := t.TempDir()
	if _, err := writeRestoredFile(openTestRoot(t, dir), strings.Repeat("n", 250), []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, false, &RestoreResult{}); err != nil {
		t.Fatalf("a 250-byte name could not be restored: %v", err)
	}
}

// A file the backup kept no permissions for gets what os.Create gives (umask,
// default ACL), as restores always did.
func TestWriteRestoredFileWithoutMetadataUsesTheDefault(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	dir := t.TempDir()
	if _, err := writeRestoredFile(openTestRoot(t, dir), "fresh.txt", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, false, &RestoreResult{}); err != nil {
		t.Fatal(err)
	}
	ref, err := os.Create(filepath.Join(dir, "reference"))
	if err != nil {
		t.Fatal(err)
	}
	ref.Close()
	want, _ := os.Stat(filepath.Join(dir, "reference"))
	if fi, _ := os.Stat(filepath.Join(dir, "fresh.txt")); fi.Mode().Perm() != want.Mode().Perm() {
		t.Fatalf("a new file is %v, want what os.Create gives: %v", fi.Mode().Perm(), want.Mode().Perm())
	}
}

// A symbolic link planted at the restore path is replaced with -overwrite,
// never written through.
func TestWriteRestoredFileDoesNotWriteThroughALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlinks")
	}
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "restored")); err != nil {
		t.Fatal(err)
	}
	if _, err := writeRestoredFile(openTestRoot(t, dir), "restored", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, true, &RestoreResult{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Fatalf("the restore wrote through a link: %q", got)
	}
	if fi, _ := os.Lstat(filepath.Join(dir, "restored")); !fi.Mode().IsRegular() {
		t.Fatalf("the link was not replaced by the file")
	}
}

// A file whose permissions the backup did not keep is written into the
// existing file with -overwrite, as restores always did, so it keeps the
// permissions it has.
func TestOverwriteWithoutKeptModeKeepsTheFilesOwnPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(out, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(out)
	if _, err := writeRestoredFile(openTestRoot(t, dir), "secret.key", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{perms: true}, true, &RestoreResult{}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(out)
	if got, _ := os.ReadFile(out); string(got) != "abc" || after.Mode().Perm() != 0o600 || !os.SameFile(before, after) {
		t.Fatalf("contents %q mode %v same file %v", got, after.Mode().Perm(), os.SameFile(before, after))
	}
}
