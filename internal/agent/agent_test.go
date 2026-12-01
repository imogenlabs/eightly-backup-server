package agent

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestCollectFilesKeepsSourceFolderName(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)
	os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("b"), 0o644)

	files, err := collectFiles([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("want 2 files, got %d (%+v)", len(files), files)
	}
	// rel keys must be forward-slash regardless of OS.
	rels := map[string]bool{}
	for _, f := range files {
		rels[f.rel] = true
	}
	top := filepath.Base(dir) + "/"
	if !rels[top+"a.txt"] || !rels[top+"sub/b.txt"] {
		t.Errorf("unexpected rel keys: %v", rels)
	}
}

func TestDynamicIndexRoundTrip(t *testing.T) {
	d1 := sha256.Sum256([]byte("chunk1"))
	d2 := sha256.Sum256([]byte("chunk2"))
	entries := []chunkfmt.DynamicEntry{{EndOffset: 6, Digest: d1}, {EndOffset: 12, Digest: d2}}
	encoded, err := encodeDynamicIndex(entries)
	if err != nil {
		t.Fatal(err)
	}
	_, got, err := chunkfmt.ReadDynamicIndex(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Digest != d1 || got[1].EndOffset != 12 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

// A backup path that is a link to a folder backs up the folder, under the name
// the user gave, as /etc does on a Mac (EBS-214). Links inside stay skipped.
func TestCollectFilesFollowsASymlinkedSourceFolder(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "private", "etc")
	os.MkdirAll(filepath.Join(real, "ssh"), 0o755)
	os.WriteFile(filepath.Join(real, "hosts"), []byte("127.0.0.1 localhost\n"), 0o644)
	os.WriteFile(filepath.Join(real, "ssh", "ssh_config"), []byte("Host *\n"), 0o644)
	os.Symlink(filepath.Join(real, "hosts"), filepath.Join(real, "hosts-link"))
	link := filepath.Join(base, "etc")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks not available:", err)
	}

	files, err := collectFiles([]string{link})
	if err != nil {
		t.Fatal(err)
	}
	rels := map[string]bool{}
	for _, f := range files {
		rels[f.rel] = true
	}
	if len(files) != 2 || !rels["etc/hosts"] || !rels["etc/ssh/ssh_config"] {
		t.Fatalf("want etc/hosts and etc/ssh/ssh_config, got %v", rels)
	}
}

// A single file given through a link is read from its target and keeps the
// name the user gave (EBS-214).
func TestCollectFilesReadsALinkedFileFromItsTarget(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "data", "real.conf")
	os.MkdirAll(filepath.Dir(target), 0o755)
	os.WriteFile(target, []byte("x=1\n"), 0o644)
	link := filepath.Join(base, "app.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks not available:", err)
	}
	files, err := collectFiles([]string{link})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(target)
	if len(files) != 1 || files[0].rel != "app.conf" || files[0].abs != want {
		t.Fatalf("got %+v, want one file app.conf read from %s", files, want)
	}
}

// Only a drive letter may reach the snapshot's PowerShell (CodeRabbit on #156).
func TestOnlyDriveLettersAreSnapshotVolumes(t *testing.T) {
	for _, v := range []string{"C:", "D:", "Z:"} {
		if !isDriveVolume(v) {
			t.Errorf("%q refused", v)
		}
	}
	for _, v := range []string{"", "c", "C", "CD:", `\\host\share`, `\\host\x' -and $(Start-Process calc) -and 'x`, "1:", "C:\\"} {
		if isDriveVolume(v) {
			t.Errorf("%q accepted", v)
		}
	}
}
