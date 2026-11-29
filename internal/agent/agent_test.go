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
