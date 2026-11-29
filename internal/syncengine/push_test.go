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
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type fakePusher struct {
	remoteSnaps     map[string][]string // "type/id" -> timestamps already on remote
	sessions        int
	uploadedChunks  map[string][]byte
	uploadedFiles   map[string][]byte
	finished        int
	cancelled       int
	failUploadChunk bool
	pathFormats     []int
}

func newFakePusher() *fakePusher {
	return &fakePusher{
		remoteSnaps:    map[string][]string{},
		uploadedChunks: map[string][]byte{},
		uploadedFiles:  map[string][]byte{},
	}
}

func (f *fakePusher) ListSnapshots(_, typ, id string) ([]string, error) {
	return f.remoteSnaps[typ+"/"+id], nil
}
func (f *fakePusher) CreateSession(_, _, _, _ string, pathFormat int) (string, error) {
	f.pathFormats = append(f.pathFormats, pathFormat)
	f.sessions++
	return fmt.Sprintf("sess%d", f.sessions), nil
}
func (f *fakePusher) CheckChunks(_ string, digests []string) ([]string, error) {
	return digests, nil // remote is missing everything
}
func (f *fakePusher) UploadChunk(_, digest string, data []byte) error {
	if f.failUploadChunk {
		return fmt.Errorf("simulated upload failure")
	}
	f.uploadedChunks[digest] = data
	return nil
}
func (f *fakePusher) UploadFile(_, _, filename string, data []byte) error {
	f.uploadedFiles[filename] = data
	return nil
}
func (f *fakePusher) FinishSession(string) error { f.finished++; return nil }
func (f *fakePusher) CancelSession(string) error { f.cancelled++; return nil }

func buildLocalSnapshot(t *testing.T, local string) []string {
	t.Helper()
	cs, err := bkp.NewEncryptedChunkStore(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	chunkA := []byte("local chunk A, first block of bytes here")
	chunkB := []byte("local chunk B, the second block of data!")
	dA := sha256.Sum256(chunkA)
	dB := sha256.Sum256(chunkB)
	if _, err := cs.PutChunk(hex.EncodeToString(dA[:]), chunkA); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PutChunk(hex.EncodeToString(dB[:]), chunkB); err != nil {
		t.Fatal(err)
	}

	snapDir := filepath.Join(local, "vm", "100", "2026-06-05T12:00:00Z")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var fidx bytes.Buffer
	_ = bkp.WriteFixedIndex(&fidx, uint64(len(chunkA))*2, uint64(len(chunkA)), [][32]byte{dA, dB})
	if err := os.WriteFile(filepath.Join(snapDir, "disk.img.fidx"), fidx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{BackupType: "vm", BackupID: "100", BackupTime: time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	return []string{hex.EncodeToString(dA[:]), hex.EncodeToString(dB[:])}
}

func TestRunPushUploadsAndDedups(t *testing.T) {
	local := t.TempDir()
	digests := buildLocalSnapshot(t, local)
	p := newFakePusher()

	res, err := RunPush(local, p, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPushed != 1 || res.ChunksPushed != 2 {
		t.Fatalf("first push: want 1 snapshot/2 chunks, got %+v", res)
	}
	for _, d := range digests {
		if _, ok := p.uploadedChunks[d]; !ok {
			t.Errorf("chunk %s not uploaded", d[:12])
		}
	}
	if _, ok := p.uploadedFiles["disk.img.fidx"]; !ok {
		t.Error("index file not uploaded")
	}
	if p.finished != 1 {
		t.Errorf("expected 1 finished session, got %d", p.finished)
	}

	// Second push: the remote now has the snapshot -> skipped.
	p.remoteSnaps["vm/100"] = []string{"2026-06-05T12:00:00Z"}
	res2, err := RunPush(local, p, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res2.SnapshotsSkipped != 1 || res2.SnapshotsPushed != 0 {
		t.Fatalf("second push should skip, got %+v", res2)
	}
}

func TestRunPushCancelsOnFailure(t *testing.T) {
	local := t.TempDir()
	buildLocalSnapshot(t, local)
	p := newFakePusher()
	p.failUploadChunk = true

	res, err := RunPush(local, p, "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPushed != 0 || len(res.Errors) != 1 {
		t.Fatalf("expected 0 pushed + 1 error, got %+v", res)
	}
	if p.cancelled != 1 {
		t.Errorf("failed push should cancel the remote session, got %d cancels", p.cancelled)
	}
	if p.finished != 0 {
		t.Errorf("failed push should not finish, got %d", p.finished)
	}
}
