package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// noHardLinks makes publish see a file system without hard links (FAT,
// exFAT), as a real one reports it.
func noHardLinks(t *testing.T) {
	t.Helper()
	saved := publishLink
	t.Cleanup(func() { publishLink = saved })
	publishLink = func(*os.Root, string, string) error {
		return &os.LinkError{Op: "link", Err: syscall.ENOSYS}
	}
}

// hasRenameNoReplace reports whether the drive under root has a rename that
// refuses a taken name.
func hasRenameNoReplace(t *testing.T, root *os.Root) bool {
	t.Helper()
	f, err := root.Create(".probe")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	err = renameNoReplace(root, ".probe", ".probe-2")
	root.Remove(".probe")
	root.Remove(".probe-2")
	if err != nil && !errors.Is(err, errors.ErrUnsupported) {
		t.Fatal(err)
	}
	return err == nil
}

func leftTemps(t *testing.T, dir string) []string {
	t.Helper()
	var left []string
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".ebs-restore-") {
			left = append(left, e.Name())
		}
	}
	return left
}

// On a drive without hard links, -overwrite still never replaces a file that
// appears at an empty name while the restore runs.
func TestOverwriteWithoutHardLinksLeavesAFileThatAppearsMeanwhile(t *testing.T) {
	noHardLinks(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "secret.key")
	fetch := func(d string) ([]byte, error) {
		if _, err := os.Stat(out); err != nil {
			if err := os.WriteFile(out, []byte("theirs"), 0o600); err != nil {
				return nil, err
			}
		}
		return abc(d)
	}
	_, err := writeRestoredFile(openTestRoot(t, dir), "secret.key", []chunkfmt.DynamicEntry{{EndOffset: 3}}, fetch, nil, metaPolicy{perms: true}, true, &RestoreResult{})
	if err == nil || !strings.Contains(err.Error(), "appeared") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(out); string(got) != "theirs" {
		t.Fatalf("the file that appeared was replaced: %q", got)
	}
	if left := leftTemps(t, dir); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

// The same when the file appeared before this file's turn came.
func TestOverwriteWithoutHardLinksLeavesAFileCreatedDuringAnEarlierDownload(t *testing.T) {
	noHardLinks(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "late"), []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := writeRestoredFileFrom(openTestRoot(t, dir), "late", nil, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{perms: true}, true, &RestoreResult{})
	if err == nil || !strings.Contains(err.Error(), "appeared") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "late")); string(got) != "theirs" {
		t.Fatalf("the file that appeared was replaced: %q", got)
	}
}

// On a drive without hard links, -overwrite still adds a file at an empty
// name, and still replaces the file that was at the name when it was checked.
func TestOverwriteWithoutHardLinksAddsAndReplaces(t *testing.T) {
	noHardLinks(t)
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	if _, err := writeRestoredFileFrom(root, "new", nil, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{perms: true}, true, &RestoreResult{}); err != nil {
		t.Fatalf("adding at an empty name: %v", err)
	}
	old := filepath.Join(dir, "old")
	if err := os.WriteFile(old, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writeRestoredFileFrom(root, "old", before, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{perms: true}, true, &RestoreResult{}); err != nil {
		t.Fatalf("replacing the file that was checked: %v", err)
	}
	for _, n := range []string{"new", "old"} {
		if got, _ := os.ReadFile(filepath.Join(dir, n)); string(got) != "abc" {
			t.Fatalf("%s holds %q", n, got)
		}
	}
	if left := leftTemps(t, dir); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

// Without -overwrite, a drive without hard links is no longer refused: the
// file is added by a rename that refuses a taken name, and a file that
// appears meanwhile is still left as it is.
func TestWithoutOverwriteOrHardLinksAddsButNeverReplaces(t *testing.T) {
	noHardLinks(t)
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	if !hasRenameNoReplace(t, root) {
		// Such a drive (FAT on macOS) is still refused, and nothing is added.
		if err := canAddWithoutReplacing(root); err == nil {
			t.Fatal("a drive with neither hard links nor a rename that refuses a taken name was accepted")
		}
		_, err := writeRestoredFileFrom(root, "new", nil, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{perms: true}, false, &RestoreResult{})
		if err == nil || !strings.Contains(err.Error(), "cannot add a file without a chance of replacing one") {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "new")); err == nil {
			t.Fatal("a file was added on a drive that cannot add without replacing")
		}
		return
	}
	if err := canAddWithoutReplacing(root); err != nil {
		t.Fatalf("a drive with a rename that refuses a taken name was refused: %v", err)
	}
	if _, err := writeRestoredFileFrom(root, "new", nil, []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{perms: true}, false, &RestoreResult{}); err != nil {
		t.Fatalf("adding at an empty name: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "new")); string(got) != "abc" {
		t.Fatalf("new holds %q", got)
	}
	out := filepath.Join(dir, "late")
	fetch := func(d string) ([]byte, error) {
		if _, err := os.Stat(out); err != nil {
			if err := os.WriteFile(out, []byte("theirs"), 0o600); err != nil {
				return nil, err
			}
		}
		return abc(d)
	}
	_, err := writeRestoredFileFrom(root, "late", nil, []chunkfmt.DynamicEntry{{EndOffset: 3}}, fetch, nil, metaPolicy{perms: true}, false, &RestoreResult{})
	if err == nil || !strings.Contains(err.Error(), "appeared") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(out); string(got) != "theirs" {
		t.Fatalf("the file that appeared was replaced: %q", got)
	}
	if left := leftTemps(t, dir); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

// The file-ID probe renames onto its own file only: a file that has taken its
// name meanwhile is left as it is.
func TestFileIDProbeNeverReplacesAnotherFile(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	var swapped string
	saved := beforeProbeRename
	t.Cleanup(func() { beforeProbeRename = saved })
	beforeProbeRename = func(name string) {
		p := filepath.Join(dir, name)
		os.Remove(p)
		if err := os.WriteFile(p, []byte("theirs"), 0o600); err != nil {
			t.Fatal(err)
		}
		swapped = p
	}
	res := &RestoreResult{}
	if res.idsSurviveRename(root, ".") {
		t.Fatal("the probe answered yes after its file was swapped")
	}
	if got, err := os.ReadFile(swapped); err != nil || string(got) != "theirs" {
		t.Fatalf("the file that took the probe's name was replaced or removed: %q %v", got, err)
	}
}

// Both drive probes work inside a folder of their own, never on a name in the
// restore folder itself, and leave the restore folder as they found it.
func TestDriveProbesStayInAFolderOfTheirOwn(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keep"), []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := openTestRoot(t, dir)
	saved := beforeProbeRename
	t.Cleanup(func() { beforeProbeRename = saved })
	calls := 0
	beforeProbeRename = func(name string) {
		calls++
		if filepath.Dir(name) == "." {
			t.Errorf("the probe renames onto %s, a name in the restore folder itself", name)
		}
	}
	(&RestoreResult{}).idsSurviveRename(root, ".")
	noHardLinks(t)
	canAddWithoutReplacing(root)
	if calls == 0 {
		t.Fatal("the probe never reached its rename")
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "keep" {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("the restore folder holds %v after the probes", names)
	}
}
