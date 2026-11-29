package cloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestMain(m *testing.M) {
	code := m.Run()
	bkp.CloseAllChunkIndexes()
	os.Exit(code)
}

// fakeBucket is an in-memory bucket. failKey makes the PUT of any key with that
// suffix fail once armed.
type fakeBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    []string
	failSuf string
}

func newFakeBucket() *fakeBucket { return &fakeBucket{objects: map[string][]byte{}} }

func (f *fakeBucket) StatObject(_ context.Context, _, key string, _ minio.StatObjectOptions) (minio.ObjectInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.objects[key]; !ok {
		return minio.ObjectInfo{}, errors.New("not found")
	}
	return minio.ObjectInfo{Key: key}, nil
}

func (f *fakeBucket) PutObject(_ context.Context, _, key string, r io.Reader, _ int64, _ minio.PutObjectOptions) (minio.UploadInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSuf != "" && strings.HasSuffix(key, f.failSuf) {
		return minio.UploadInfo{}, errors.New("injected upload failure")
	}
	b, _ := io.ReadAll(r)
	f.objects[key] = b
	f.puts = append(f.puts, key)
	return minio.UploadInfo{}, nil
}

// testSnapshot builds a datastore with one snapshot whose files sort around
// index.json: disk.fidx before it, root.files.didx after it.
func testSnapshot(t *testing.T) (dir, snapDir string, cs *bkp.ChunkStore) {
	t.Helper()
	dir = t.TempDir()
	cs = bkp.NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	chunk := []byte("late-file chunk")
	d := sha256.Sum256(chunk)
	if _, err := cs.PutChunk(hex.EncodeToString(d[:]), chunk); err != nil {
		t.Fatal(err)
	}
	snapDir = filepath.Join(dir, "host", "node1", "2026-06-06T00:00:00Z")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var idx bytes.Buffer
	if err := bkp.WriteFixedIndex(&idx, uint64(len(chunk)), uint64(len(chunk)), [][32]byte{d}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"disk.fidx", "root.files.fidx"} {
		if err := os.WriteFile(filepath.Join(snapDir, name), idx.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := &chunkfmt.Manifest{BackupType: "host", BackupID: "node1", BackupTime: time.Date(2026, 6, 6, 0, 0, 0, 0, time.UTC)}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	return dir, snapDir, cs
}

func TestPushSnapshotUploadsIndexLastAndResumes(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b"}
	b := newFakeBucket()
	ctx := context.Background()
	manifestKey := tgt.key("host", "node1", "ts", manifestName)

	// A file that sorts after index.json fails mid-upload.
	b.failSuf = "root.files.fidx"
	res := &PushResult{}
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", res); err == nil {
		t.Fatal("expected the injected failure")
	}
	if _, ok := b.objects[manifestKey]; ok {
		t.Fatal("index.json reached the bucket although a later file failed: the snapshot would look complete")
	}

	// Next run: nothing marks the snapshot complete, so it is retried and finished.
	b.failSuf = ""
	if _, err := b.StatObject(ctx, "b", manifestKey, minio.StatObjectOptions{}); err == nil {
		t.Fatal("snapshot wrongly looks complete after the failed run")
	}
	b.puts = nil
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	if got := b.puts[len(b.puts)-1]; got != manifestKey {
		t.Errorf("index.json must be the last upload, last was %s", got)
	}
	for _, n := range []string{"disk.fidx", "root.files.fidx", manifestName} {
		if _, ok := b.objects[tgt.key("host", "node1", "ts", n)]; !ok {
			t.Errorf("%s missing from bucket after re-run", n)
		}
	}
}
