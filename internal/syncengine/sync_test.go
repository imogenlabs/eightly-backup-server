package syncengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

type fakePuller struct {
	groups    []Group
	snaps     map[string][]string
	manifests map[string]*bkp.Manifest
	files     map[string][]byte
	chunks    map[string][]byte
	failChunk string // digest to fail on (simulates an unavailable chunk)
}

func (f *fakePuller) ListGroups(string) ([]Group, error) { return f.groups, nil }
func (f *fakePuller) ListSnapshots(_, typ, id string) ([]string, error) {
	return f.snaps[typ+"/"+id], nil
}
func (f *fakePuller) GetManifest(_, typ, id, ts string) (*bkp.Manifest, error) {
	m := f.manifests[typ+"/"+id+"/"+ts]
	if m == nil {
		return nil, fmt.Errorf("no manifest")
	}
	return m, nil
}
func (f *fakePuller) GetFile(_, typ, id, ts, name string) ([]byte, error) {
	b := f.files[typ+"/"+id+"/"+ts+"/"+name]
	if b == nil {
		return nil, fmt.Errorf("no file %s", name)
	}
	return b, nil
}
func (f *fakePuller) GetChunk(_, digest string) ([]byte, error) {
	if digest == f.failChunk {
		return nil, fmt.Errorf("simulated unavailable chunk")
	}
	b := f.chunks[digest]
	if b == nil {
		return nil, fmt.Errorf("no chunk %s", digest)
	}
	return b, nil
}

// buildFake constructs a remote with one vm/100 snapshot containing a single
// fixed-index file referencing two chunks.
func buildFake() (*fakePuller, []string) {
	chunkA := []byte("this is chunk A, the first block of data")
	chunkB := []byte("and this is chunk B, the second block!!!")
	dA := sha256.Sum256(chunkA)
	dB := sha256.Sum256(chunkB)

	var fidx bytes.Buffer
	// totalSize spans two chunks of len(chunkA); chunkSize = len(chunkA).
	_ = bkp.WriteFixedIndex(&fidx, uint64(len(chunkA))*2, uint64(len(chunkA)), [][32]byte{dA, dB})
	fidxBytes := fidx.Bytes()
	fidxSum := sha256.Sum256(fidxBytes)

	ts := "2026-06-05T12:00:00Z"
	m := &bkp.Manifest{
		BackupType: "vm", BackupID: "100",
		BackupTime: time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC),
		Files:      []bkp.ManifestFile{{Filename: "disk.img.fidx", Size: int64(len(fidxBytes)), CSum: hex.EncodeToString(fidxSum[:])}},
	}
	f := &fakePuller{
		groups:    []Group{{BackupType: "vm", BackupID: "100"}},
		snaps:     map[string][]string{"vm/100": {ts}},
		manifests: map[string]*bkp.Manifest{"vm/100/" + ts: m},
		files:     map[string][]byte{"vm/100/" + ts + "/disk.img.fidx": fidxBytes},
		chunks: map[string][]byte{
			hex.EncodeToString(dA[:]): chunkA,
			hex.EncodeToString(dB[:]): chunkB,
		},
	}
	return f, []string{hex.EncodeToString(dA[:]), hex.EncodeToString(dB[:])}
}

func TestRunSyncPullsAndDedups(t *testing.T) {
	local := t.TempDir()
	f, digests := buildFake()

	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 1 || res.ChunksPulled != 2 {
		t.Fatalf("first run: want 1 snapshot/2 chunks, got %+v", res)
	}
	// Snapshot published with manifest, chunks present locally.
	if _, err := os.Stat(filepath.Join(local, "vm", "100", "2026-06-05T12:00:00Z", "index.json")); err != nil {
		t.Errorf("snapshot index.json not published: %v", err)
	}
	cs := bkp.NewChunkStore(local)
	for _, d := range digests {
		if !cs.HasChunk(d) {
			t.Errorf("chunk %s not stored locally", d[:12])
		}
	}

	// Second run: snapshot already present -> skipped, nothing re-pulled.
	res2, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res2.SnapshotsSkipped != 1 || res2.SnapshotsPulled != 0 || res2.ChunksPulled != 0 {
		t.Fatalf("second run should skip everything, got %+v", res2)
	}
}

func TestRunSyncFailureLeavesNoPartialSnapshot(t *testing.T) {
	local := t.TempDir()
	f, digests := buildFake()
	f.failChunk = digests[1] // second chunk download fails

	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err) // engine-level error only for list failures; per-snapshot errors are collected
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) != 1 {
		t.Fatalf("expected 0 pulled and 1 error, got %+v", res)
	}
	// No partial snapshot dir should remain.
	if _, err := os.Stat(filepath.Join(local, "vm", "100", "2026-06-05T12:00:00Z")); !os.IsNotExist(err) {
		t.Errorf("failed snapshot left a directory behind")
	}
	// No leftover temp dirs either.
	entries, _ := os.ReadDir(filepath.Join(local, "vm", "100"))
	for _, e := range entries {
		t.Errorf("unexpected leftover in group dir: %s", e.Name())
	}
}
