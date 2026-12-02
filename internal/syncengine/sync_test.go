package syncengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type fakePuller struct {
	groups    []Group
	snaps     map[string][]string
	manifests map[string]*chunkfmt.Manifest
	files     map[string][]byte
	chunks    map[string][]byte
	failChunk string // digest to fail on (simulates an unavailable chunk)
}

func (f *fakePuller) ListGroups(string) ([]Group, error) { return f.groups, nil }
func (f *fakePuller) ListSnapshots(_, typ, id string) ([]string, error) {
	return f.snaps[typ+"/"+id], nil
}
func (f *fakePuller) GetManifest(_, typ, id, ts string) (*chunkfmt.Manifest, error) {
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
	m := &chunkfmt.Manifest{
		BackupType: "vm", BackupID: "100",
		BackupTime: time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC),
		Files:      []chunkfmt.ManifestFile{{Filename: "disk.img.fidx", Size: int64(len(fidxBytes)), CSum: hex.EncodeToString(fidxSum[:])}},
	}
	f := &fakePuller{
		groups:    []Group{{BackupType: "vm", BackupID: "100"}},
		snaps:     map[string][]string{"vm/100": {ts}},
		manifests: map[string]*chunkfmt.Manifest{"vm/100/" + ts: m},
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

// EBS-216: a pulled copy must be readable by the server that pulled it. Its
// chunks are sealed with the puller's own key and its manifest signed with it,
// whatever key the other server uses. (Until EBS-216 an encrypted pull stored
// the other server's sealed bytes verbatim, which the puller cannot open.)
func TestRunSyncSealsPulledChunksWithTheLocalKey(t *testing.T) {
	local := t.TempDir()
	f, digests := buildFake()
	f.manifests["vm/100/2026-06-05T12:00:00Z"].Encrypted = true

	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 1 || res.ChunksPulled != 2 || len(res.Errors) != 0 {
		t.Fatalf("want 1 snapshot/2 chunks/0 errors, got %+v", res)
	}
	cs, err := bkp.NewEncryptedChunkStore(local)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range digests {
		if _, err := cs.GetChunkVerified(d); err != nil {
			t.Errorf("pulled chunk %s does not open with this datastore's key: %v", d[:12], err)
		}
	}
	mk, err := chunkfmt.LoadOrCreateMasterKey(local)
	if err != nil {
		t.Fatal(err)
	}
	m, err := chunkfmt.ReadManifest(filepath.Join(local, "vm", "100", "2026-06-05T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.EnforceManifestSignature(m, mk.HMACKey(), true); err != nil {
		t.Fatalf("the pulled manifest is not signed with this datastore's key: %v", err)
	}
}

// Wrong contents from the remote are never stored.
func TestRunSyncRefusesWrongChunkContents(t *testing.T) {
	local := t.TempDir()
	f, digests := buildFake()
	f.chunks[digests[1]] = []byte("not what the digest names")
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) != 1 {
		t.Fatalf("want the snapshot refused, got %+v", res)
	}
	if bkp.NewChunkStore(local).HasChunk(digests[1]) {
		t.Fatal("a chunk with the wrong contents was stored")
	}
}

// A copy pulled before EBS-216 (manifest signed with the other server's key,
// chunks sealed with it) is pulled again on the next run, replacing it, and
// its unreadable chunks are replaced too.
func TestRunSyncHealsACopyPulledWithTheOtherKey(t *testing.T) {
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
	// The remote signs with its own key, and a pull before EBS-216 copied its
	// manifest here unchanged.
	other, _ := chunkfmt.GenerateMasterKey()
	if err := chunkfmt.SignManifestStruct(f.manifests["vm/100/"+ts], other.HMACKey()); err != nil {
		t.Fatal(err)
	}
	old := *f.manifests["vm/100/"+ts]
	if err := chunkfmt.WriteManifest(snap, &old); err != nil {
		t.Fatal(err)
	}
	foreign := bkp.NewChunkStore(local)
	foreign.Init()
	foreign.SetEncryptionKey(other.EncryptionKey())
	if _, err := foreign.PutChunk(digests[0], f.chunks[digests[0]]); err != nil {
		t.Fatal(err)
	}

	folderBefore, _ := os.Stat(snap)
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 1 || len(res.Errors) != 0 {
		t.Fatalf("want the old copy pulled again, got %+v", res)
	}
	// The folder itself stays: only its files and then its manifest are
	// replaced, so the snapshot's name is never empty.
	if folderAfter, err := os.Stat(snap); err != nil || !os.SameFile(folderBefore, folderAfter) {
		t.Fatalf("the snapshot's folder was replaced: %v", err)
	}
	cs, _ := bkp.NewEncryptedChunkStore(local)
	for _, d := range digests {
		if _, err := cs.GetChunkVerified(d); err != nil {
			t.Errorf("chunk %s still unreadable: %v", d[:12], err)
		}
	}
	mk, _ := chunkfmt.LoadOrCreateMasterKey(local)
	m, err := chunkfmt.ReadManifest(snap)
	if err != nil || chunkfmt.EnforceManifestSignature(m, mk.HMACKey(), true) != nil {
		t.Fatalf("the healed manifest is not signed with this datastore's key: %v", err)
	}
	// A second run finds nothing to do.
	res, err = RunSync(local, f, "remote", nil)
	if err != nil || res.SnapshotsSkipped != 1 || res.SnapshotsPulled != 0 {
		t.Fatalf("second run: %+v %v", res, err)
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

// A pulled snapshot keeps the manifest's path_format, or an agent restore from
// the copy would decode its file names the old way.
func TestRunSyncKeepsPathFormat(t *testing.T) {
	local := t.TempDir()
	f, _ := buildFake()
	f.manifests["vm/100/2026-06-05T12:00:00Z"].PathFormat = chunkfmt.PathFormatEscaped

	if _, err := RunSync(local, f, "remote", nil); err != nil {
		t.Fatal(err)
	}
	m, err := chunkfmt.ReadManifest(filepath.Join(local, "vm", "100", "2026-06-05T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if m.PathFormat != chunkfmt.PathFormatEscaped {
		t.Errorf("pulled manifest path_format = %d, want %d", m.PathFormat, chunkfmt.PathFormatEscaped)
	}
}

// Names from the remote become local paths, and healing deletes a folder at
// one: a type, id or time that could leave the datastore is refused.
func TestRunSyncRefusesUnsafeRemoteNames(t *testing.T) {
	parent := t.TempDir()
	local := filepath.Join(parent, "store")
	if err := os.Mkdir(local, 0o755); err != nil {
		t.Fatal(err)
	}
	f, _ := buildFake()
	f.groups = append(f.groups, Group{BackupType: "vm", BackupID: "../../escape"}, Group{BackupType: "../x", BackupID: "100"})
	f.snaps["vm/100"] = append(f.snaps["vm/100"], "../../../tmp")
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 1 || len(res.Errors) != 3 {
		t.Fatalf("want 1 pulled and 3 refusals, got %+v", res)
	}
	if entries, _ := os.ReadDir(parent); len(entries) != 1 {
		t.Fatalf("something was created beside the datastore: %d entries", len(entries))
	}
}

// A chunk already here that this datastore cannot read (stored unsealed, or
// sealed with another key) is replaced the first time any snapshot needs it,
// not only when its old snapshot is healed.
func TestRunSyncReplacesAnUnreadableChunkForANewSnapshot(t *testing.T) {
	local := t.TempDir()
	f, digests := buildFake()
	other, _ := chunkfmt.GenerateMasterKey()
	foreign := bkp.NewChunkStore(local)
	foreign.Init()
	foreign.SetEncryptionKey(other.EncryptionKey())
	if _, err := foreign.PutChunk(digests[1], f.chunks[digests[1]]); err != nil {
		t.Fatal(err)
	}
	res, err := RunSync(local, f, "remote", nil)
	if err != nil || res.SnapshotsPulled != 1 || len(res.Errors) != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	cs, _ := bkp.NewEncryptedChunkStore(local)
	if _, err := cs.GetChunkVerified(digests[1]); err != nil {
		t.Fatalf("the unreadable chunk was reused: %v", err)
	}
}

// The sync client refuses a redirect instead of following it to another host
// or to plain HTTP.
func TestClientRefusesRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the redirect was followed")
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	c := NewClient("127.0.0.1", 1, "tok", "", 0, true)
	c.baseURL = srv.URL
	c.http.Transport = srv.Client().Transport
	if _, err := c.GetChunk("ds", strings.Repeat("a", 64)); err == nil {
		t.Fatal("a redirect was not refused")
	}
}

// An unencrypted chunk from before at-rest encryption is replaced by a copy
// sealed with this datastore's key, the one form every reader here uses: the
// pulled snapshot is readable, and an older unencrypted snapshot that shares
// the chunk still verifies.
func TestRunSyncSealsAnOldUnsealedChunk(t *testing.T) {
	local := t.TempDir()
	f, digests := buildFake()
	plain := bkp.NewChunkStore(local)
	plain.Init()
	if _, err := plain.PutChunk(digests[0], f.chunks[digests[0]]); err != nil {
		t.Fatal(err)
	}
	if _, err := RunSync(local, f, "remote", nil); err != nil {
		t.Fatal(err)
	}
	cs, _ := bkp.NewEncryptedChunkStore(local)
	if _, err := cs.GetChunkVerified(digests[0]); err != nil {
		t.Fatalf("the pulled snapshot cannot read its chunk: %v", err)
	}
}

// A snapshot here with another key is replaced only when the remote's copy
// carries that same key, proving it was pulled from this remote. Any other
// copy is left exactly as it is.
func TestRunSyncLeavesACopyFromElsewhereAlone(t *testing.T) {
	local := t.TempDir()
	f, _ := buildFake()
	ts := "2026-06-05T12:00:00Z"
	snap := filepath.Join(local, "vm", "100", ts)
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	third, _ := chunkfmt.GenerateMasterKey()
	old := *f.manifests["vm/100/"+ts]
	if err := chunkfmt.SignManifestStruct(&old, third.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snap, &old); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(snap, "index.json"))
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "not pulled from this remote") {
		t.Fatalf("res=%+v", res)
	}
	if after, _ := os.ReadFile(filepath.Join(snap, "index.json")); string(after) != string(before) {
		t.Fatal("a copy from elsewhere was changed")
	}
}

// A link on the way to a snapshot is refused: a pull never writes, and a heal
// never deletes, through it.
func TestRunSyncRefusesALinkInThePath(t *testing.T) {
	local := t.TempDir()
	outside := t.TempDir()
	f, _ := buildFake()
	if err := os.Symlink(outside, filepath.Join(local, "vm")); err != nil {
		t.Skip("symlinks not available")
	}
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) == 0 {
		t.Fatalf("res=%+v", res)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("%d items were written through the link", len(entries))
	}
}

// A run that pulls nothing leaves a keyless datastore keyless, so the owner
// can still restore it from the cloud with their own recovery key.
func TestRunSyncWithNothingToPullCreatesNoKey(t *testing.T) {
	local := t.TempDir()
	f := &fakePuller{chunks: map[string][]byte{}, files: map[string][]byte{}, manifests: map[string]*chunkfmt.Manifest{}, snaps: map[string][]string{}}
	if _, err := RunSync(local, f, "remote", nil); err != nil {
		t.Fatal(err)
	}
	if chunkfmt.MasterKeyExists(local) {
		t.Fatal("a key was created though nothing was pulled")
	}
}

// A pulled manifest is signed here, so a file the remote lists without a
// checksum is refused rather than signed unchecked.
func TestRunSyncRefusesAFileWithoutAChecksum(t *testing.T) {
	local := t.TempDir()
	f, _ := buildFake()
	f.manifests["vm/100/2026-06-05T12:00:00Z"].Files[0].CSum = ""
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "without a checksum") {
		t.Fatalf("res=%+v", res)
	}
}

// Even with the remote's key, a copy that is not the remote's own signed
// manifest (here one with different contents) is left alone.
func TestRunSyncHealsOnlyTheRemotesOwnCopy(t *testing.T) {
	local := t.TempDir()
	f, _ := buildFake()
	ts := "2026-06-05T12:00:00Z"
	snap := filepath.Join(local, "vm", "100", ts)
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	other, _ := chunkfmt.GenerateMasterKey()
	if err := chunkfmt.SignManifestStruct(f.manifests["vm/100/"+ts], other.HMACKey()); err != nil {
		t.Fatal(err)
	}
	old := *f.manifests["vm/100/"+ts]
	old.ChunkCount++
	if err := chunkfmt.SignManifestStruct(&old, other.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snap, &old); err != nil {
		t.Fatal(err)
	}
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "not pulled from this remote") {
		t.Fatalf("res=%+v", res)
	}
}

// A replayed signature over a different file list is not the remote's own
// copy: the heal is refused.
func TestRunSyncRefusesAReplayedSignature(t *testing.T) {
	local := t.TempDir()
	f, _ := buildFake()
	ts := "2026-06-05T12:00:00Z"
	snap := filepath.Join(local, "vm", "100", ts)
	if err := os.MkdirAll(snap, 0o755); err != nil {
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
	// The remote now serves the same signature over a changed file list.
	served := *f.manifests["vm/100/"+ts]
	served.Files = append([]chunkfmt.ManifestFile{}, served.Files...)
	served.Files[0].Size++
	f.manifests["vm/100/"+ts] = &served
	res, err := RunSync(local, f, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "not pulled from this remote") {
		t.Fatalf("res=%+v", res)
	}
}
