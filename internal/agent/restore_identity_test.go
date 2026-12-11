package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

var oneAbc = []chunkfmt.DynamicEntry{{EndOffset: 3}}

// restoreOver restores "f" over an existing file with kept permissions, so the
// new file is built beside it and renamed into place.
func restoreOver(t *testing.T, dir string) error {
	t.Helper()
	root := openTestRoot(t, dir)
	me := &metaEntry{Path: "f", Kind: kindFile, Mode: u32(0o600)}
	_, err := writeRestoredFile(root, "f", oneAbc, abc, me, metaPolicy{perms: true}, true, &RestoreResult{})
	return err
}

func withHooks(t *testing.T, same func(a, b os.FileInfo) bool, after func()) {
	t.Helper()
	s, a := publishedSameFile, afterPublish
	t.Cleanup(func() { publishedSameFile, afterPublish = s, a })
	if same != nil {
		publishedSameFile = same
	}
	if after != nil {
		afterPublish = after
	}
}

func existing(t *testing.T) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// FAT and exFAT give a file a new ID when it is renamed. An -overwrite restore
// there must still work.
func TestOverwriteOnADriveWhoseFileIdsChangeOnRename(t *testing.T) {
	withHooks(t, func(a, b os.FileInfo) bool { return false }, nil)
	dir := existing(t)
	if err := restoreOver(t, dir); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "f")); string(got) != "abc" {
		t.Fatalf("f = %q", got)
	}
}

// On such a drive a file swapped in right after publishing is still caught,
// by its contents.
func TestSwapIsCaughtOnADriveWhoseFileIdsChangeOnRename(t *testing.T) {
	dir := existing(t)
	withHooks(t, func(a, b os.FileInfo) bool { return false }, func() {
		os.WriteFile(filepath.Join(dir, "f"), []byte("evl"), 0o600) // same size
	})
	err := restoreOver(t, dir)
	if err == nil || !strings.Contains(err.Error(), "replaced by something else") {
		t.Fatalf("err = %v", err)
	}
}

// Where IDs are stable the ID is the check: a different file renamed over the
// name is refused, even with the same contents.
func TestSwapIsCaughtWhereFileIdsAreStable(t *testing.T) {
	dir := existing(t)
	withHooks(t, nil, func() {
		os.WriteFile(filepath.Join(dir, "other"), []byte("abc"), 0o600)
		os.Rename(filepath.Join(dir, "other"), filepath.Join(dir, "f"))
	})
	err := restoreOver(t, dir)
	if err == nil || !strings.Contains(err.Error(), "replaced by something else") {
		t.Fatalf("err = %v", err)
	}
}

// A normal restore on a drive with stable IDs is untouched.
func TestOverwriteWhereFileIdsAreStable(t *testing.T) {
	dir := existing(t)
	if err := restoreOver(t, dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "f")); string(got) != "abc" {
		t.Fatalf("f = %q", got)
	}
}
