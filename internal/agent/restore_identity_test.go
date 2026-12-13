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

// A different file renamed over the name right after publishing is refused on
// any drive: by file ID where IDs survive a rename, by contents where not.
func TestSwapIsCaughtOnAnyDrive(t *testing.T) {
	dir := existing(t)
	withHooks(t, nil, func() {
		os.WriteFile(filepath.Join(dir, "other"), []byte("xyz"), 0o600)
		os.Rename(filepath.Join(dir, "other"), filepath.Join(dir, "f"))
	})
	err := restoreOver(t, dir)
	if err == nil || !strings.Contains(err.Error(), "replaced by something else") {
		t.Fatalf("err = %v", err)
	}
}

// A different file with the same contents is refused where file IDs survive a
// rename (the ID is the check). Where they do not, contents are the check, and
// a file with the same contents is accepted: there is nothing to catch.
func TestSameContentsSwapDependsOnTheDrive(t *testing.T) {
	dir := existing(t)
	stable := (&RestoreResult{}).idsSurviveRename(openTestRoot(t, dir), ".")
	withHooks(t, nil, func() {
		if err := os.WriteFile(filepath.Join(dir, "other"), []byte("abc"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, "other"), filepath.Join(dir, "f")); err != nil {
			t.Fatal(err)
		}
	})
	err := restoreOver(t, dir)
	if stable && (err == nil || !strings.Contains(err.Error(), "replaced by something else")) {
		t.Fatalf("stable IDs: err = %v, want a refusal", err)
	}
	if !stable && err != nil {
		t.Fatalf("IDs change on rename, same contents: err = %v, want none", err)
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

// A real backup restored twice with -overwrite (the first time onto an empty
// folder, where a drive without hard links puts each file in place by rename)
// matches the source. Run it with TMP on a FAT or exFAT drive to prove those.
func TestOverwriteRestoreRoundTrip(t *testing.T) {
	src := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"one": "first file", "sub/two": "second file", "empty": ""}
	for n, body := range files {
		if err := os.WriteFile(filepath.Join(src, filepath.FromSlash(n)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, cfg := newLoop(t)
	cfg.Paths = []string{src}
	br, err := Backup(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Overwrite = true
	dest := t.TempDir()
	for pass := 1; pass <= 2; pass++ {
		if _, err := Restore(cfg, br.Timestamp, dest, nil); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		for n, body := range files {
			got, err := os.ReadFile(filepath.Join(dest, "data", filepath.FromSlash(n)))
			if err != nil || string(got) != body {
				t.Fatalf("pass %d: %s = %q, %v", pass, n, got, err)
			}
		}
	}
}

// The answer is kept per folder: a drive can differ between folders, and a
// folder that could not be probed must not decide for the others.
func TestIdProbeIsPerFolder(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "a"), 0o755)
	os.MkdirAll(filepath.Join(dir, "b"), 0o755)
	root := openTestRoot(t, dir)
	res := &RestoreResult{}
	withHooks(t, func(a, b os.FileInfo) bool { return false }, nil)
	if res.idsSurviveRename(root, "a") {
		t.Fatal("a: IDs reported stable")
	}
	publishedSameFile = func(a, b os.FileInfo) bool { return true } // a drive that keeps IDs, whatever this one does
	if !res.idsSurviveRename(root, "b") {
		t.Fatal("b: decided by a")
	}
	if res.idsSurviveRename(root, "a") {
		t.Fatal("a: answer not kept")
	}
	if res.idsSurviveRename(root, "missing") {
		t.Fatal("a folder that cannot be probed must say no")
	}
}
