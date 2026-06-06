package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type fakeRepair struct {
	chunks map[string][]byte // digest -> raw on-disk (compressed) bytes
	fail   bool
}

func (f *fakeRepair) FetchChunk(digest string) ([]byte, error) {
	if f.fail {
		return nil, fmt.Errorf("no repair source reachable")
	}
	b := f.chunks[digest]
	if b == nil {
		return nil, fmt.Errorf("chunk %s not on remote", digest)
	}
	return b, nil
}

// setupRepairable creates a datastore with one snapshot referencing one chunk,
// and returns the chunk's hex digest plus a repair source holding its raw bytes.
func setupRepairable(t *testing.T) (string, *ChunkStore, string, *fakeRepair) {
	t.Helper()
	ds := t.TempDir()
	cs := NewChunkStore(ds)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	dHex, dRaw := writeChunk(t, cs, []byte("the one good chunk worth healing"))
	raw, err := cs.GetChunkEncrypted(dHex) // on-disk (compressed) bytes
	if err != nil {
		t.Fatal(err)
	}

	// A verifiable snapshot needs both the .fidx and a manifest (index.json)
	// listing it — verify reads the manifest to know which files to check.
	snapDir := filepath.Join(ds, "vm", "100", "2026-06-05T12:00:00Z")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fidx := indexBytes(t, []string{dHex}, ".fidx")
	if err := os.WriteFile(filepath.Join(snapDir, "disk.img.fidx"), fidx, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fidx)
	m := &chunkfmt.Manifest{
		BackupType: "vm", BackupID: "100",
		BackupTime: time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC),
		Files:      []chunkfmt.ManifestFile{{Filename: "disk.img.fidx", Size: int64(len(fidx)), CSum: hex.EncodeToString(sum[:])}},
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	_ = dRaw
	return ds, cs, dHex, &fakeRepair{chunks: map[string][]byte{dHex: raw}}
}

func TestVerifyRepairsMissingChunk(t *testing.T) {
	ds, cs, dHex, repair := setupRepairable(t)
	if err := cs.DeleteChunk(dHex); err != nil {
		t.Fatal(err)
	}
	res, err := RunVerifyWithRepair(ds, repair, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ChunksRepaired != 1 || res.ChunksUnrepairable != 0 || res.ChunksMissing != 0 {
		t.Fatalf("want 1 repaired / 0 unrepairable / 0 missing, got %+v", res)
	}
	if !cs.HasChunk(dHex) || cs.VerifyChunk(dHex) != nil {
		t.Error("chunk should be intact after repair")
	}
}

func TestVerifyRepairsCorruptChunk(t *testing.T) {
	ds, cs, dHex, repair := setupRepairable(t)
	p, _ := cs.chunkPath(dHex)
	if err := os.WriteFile(p, []byte("corrupted garbage not valid zstd"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := RunVerifyWithRepair(ds, repair, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ChunksRepaired != 1 || res.ChunksCorrupt != 0 || res.ChunksUnrepairable != 0 {
		t.Fatalf("want 1 repaired / 0 corrupt / 0 unrepairable, got %+v", res)
	}
	if cs.VerifyChunk(dHex) != nil {
		t.Error("corrupt chunk should verify after repair")
	}
}

func TestVerifyUnrepairableWhenNoSource(t *testing.T) {
	ds, cs, dHex, repair := setupRepairable(t)
	repair.fail = true
	if err := cs.DeleteChunk(dHex); err != nil {
		t.Fatal(err)
	}
	res, err := RunVerifyWithRepair(ds, repair, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ChunksUnrepairable != 1 || res.ChunksMissing != 1 || res.ChunksRepaired != 0 {
		t.Fatalf("want 1 unrepairable / 1 missing / 0 repaired, got %+v", res)
	}
}

func TestVerifyNoRepairSourceStillReports(t *testing.T) {
	ds, cs, dHex, _ := setupRepairable(t)
	if err := cs.DeleteChunk(dHex); err != nil {
		t.Fatal(err)
	}
	res, err := RunVerifyWithRepair(ds, nil, nil) // no repair source
	if err != nil {
		t.Fatal(err)
	}
	if res.ChunksMissing != 1 || res.ChunksRepaired != 0 || res.ChunksUnrepairable != 0 {
		t.Fatalf("want 1 missing / 0 repaired / 0 unrepairable, got %+v", res)
	}
}
