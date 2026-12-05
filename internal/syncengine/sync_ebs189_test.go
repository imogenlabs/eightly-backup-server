package syncengine

import (
	"os"
	"path/filepath"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func cleanLocal(t *testing.T, dir string) {
	t.Helper()
	if err := bkp.NewChunkStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := bkp.RunCleanup(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := bkp.CleanSince(dir); !ok {
		t.Fatal("setup: the datastore is not clean")
	}
}

// A pull whose chunks are all here already writes no chunk, so the publish of
// the snapshot is the only thing that can tell the next cleanup to look.
func TestEBS189_APublishCountsAsAChange(t *testing.T) {
	local := t.TempDir()
	f, _ := buildFake()
	if _, err := RunSync(local, f, "remote", nil); err != nil {
		t.Fatal(err)
	}
	// A second snapshot on the remote with the same files, so the same chunks.
	first, second := "2026-06-05T12:00:00Z", "2026-06-06T12:00:00Z"
	m := *f.manifests["vm/100/"+first]
	m2 := m
	m2.BackupTime = m.BackupTime.AddDate(0, 0, 1)
	f.snaps["vm/100"] = []string{first, second}
	f.manifests["vm/100/"+second] = &m2
	f.files["vm/100/"+second+"/disk.img.fidx"] = f.files["vm/100/"+first+"/disk.img.fidx"]
	cleanLocal(t, local)

	res, err := RunSync(local, f, "remote", nil)
	if err != nil || res.SnapshotsPulled != 1 || res.ChunksPulled != 0 {
		t.Fatalf("want the snapshot published with no chunk written: %+v %v", res, err)
	}
	if _, ok := bkp.CleanSince(local); ok {
		t.Fatal("a snapshot was published and the datastore still counts as clean")
	}
	if _, err := os.Stat(filepath.Join(local, "vm", "100", second, "index.json")); err != nil {
		t.Fatal(err)
	}
}

// Replacing an older copy in place, with every chunk already readable here, is
// likewise only visible through the replacement itself.
func TestEBS189_AnInPlaceReplacementCountsAsAChange(t *testing.T) {
	local := t.TempDir()
	f, digests := buildFake()
	ts := "2026-06-05T12:00:00Z"
	snap := filepath.Join(local, "vm", "100", ts)
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "disk.img.fidx"), f.files["vm/100/"+ts+"/disk.img.fidx"], 0o644); err != nil {
		t.Fatal(err)
	}
	other, _ := chunkfmt.GenerateMasterKey()
	if err := chunkfmt.SignManifestStruct(f.manifests["vm/100/"+ts], other.HMACKey()); err != nil {
		t.Fatal(err)
	}
	old := *f.manifests["vm/100/"+ts]
	if err := chunkfmt.WriteManifest(snap, &old); err != nil {
		t.Fatal(err)
	}
	cs := bkp.NewChunkStore(local)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	mk, err := chunkfmt.LoadOrCreateMasterKey(local)
	if err != nil {
		t.Fatal(err)
	}
	cs.SetEncryptionKey(mk.EncryptionKey())
	for _, d := range digests {
		if _, err := cs.PutChunk(d, f.chunks[d]); err != nil {
			t.Fatal(err)
		}
	}
	cleanLocal(t, local)

	res, err := RunSync(local, f, "remote", nil)
	if err != nil || res.SnapshotsPulled != 1 || res.ChunksPulled != 0 {
		t.Fatalf("want the old copy replaced with no chunk written: %+v %v", res, err)
	}
	if _, ok := bkp.CleanSince(local); ok {
		t.Fatal("a copy was replaced in place and the datastore still counts as clean")
	}
}
