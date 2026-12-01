package cloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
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
	retain  map[string]time.Time
	// failRetention makes PutObjectRetention fail for this key, failStat
	// StatObject.
	failRetention    string
	failStat         string
	failGetRetention string
	// raceMarker: a PutObject of this key finds raceValue already written.
	raceMarker, raceValue string
	// failGet makes every Get fail, failGetKey one key (import tests).
	failGet    bool
	failGetKey string
}

func newFakeBucket() *fakeBucket {
	return &fakeBucket{objects: map[string][]byte{}, retain: map[string]time.Time{}}
}

func (f *fakeBucket) StatObject(_ context.Context, _, key string, _ minio.StatObjectOptions) (minio.ObjectInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if key == f.failStat {
		return minio.ObjectInfo{}, errors.New("injected stat failure")
	}
	if _, ok := f.objects[key]; !ok {
		return minio.ObjectInfo{}, minio.ErrorResponse{Code: "NoSuchKey", StatusCode: http.StatusNotFound}
	}
	return minio.ObjectInfo{Key: key}, nil
}

func (f *fakeBucket) PutObject(_ context.Context, _, key string, r io.Reader, _ int64, o minio.PutObjectOptions) (minio.UploadInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSuf != "" && strings.HasSuffix(key, f.failSuf) {
		return minio.UploadInfo{}, errors.New("injected upload failure")
	}
	// Another writer creates this key just before us, and the bucket refuses
	// our create-only write.
	if key == f.raceMarker {
		f.objects[key] = []byte(f.raceValue)
		return minio.UploadInfo{}, minio.ErrorResponse{Code: "PreconditionFailed", StatusCode: http.StatusPreconditionFailed}
	}
	b, _ := io.ReadAll(r)
	f.objects[key] = b
	if !o.RetainUntilDate.IsZero() {
		f.retain[key] = o.RetainUntilDate
	}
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

func (f *fakeBucket) GetObjectRetention(_ context.Context, _, key, _ string) (*minio.RetentionMode, *time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if key == f.failGetRetention {
		return nil, nil, errors.New("injected retention read failure")
	}
	u, ok := f.retain[key]
	if !ok {
		return nil, nil, minio.ErrorResponse{Code: "NoSuchObjectLockConfiguration", StatusCode: http.StatusNotFound}
	}
	m := minio.Compliance
	return &m, &u, nil
}

func (f *fakeBucket) PutObjectRetention(_ context.Context, _, key string, o minio.PutObjectRetentionOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if key == f.failRetention {
		return errors.New("injected retention failure")
	}
	f.retain[key] = *o.RetainUntilDate
	return nil
}

func TestSharedChunkRetentionExtendedNeverShortened(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	ctx := context.Background()
	digests, err := bkp.SnapshotDigests(snapDir)
	if err != nil || len(digests) != 1 {
		t.Fatalf("digests: %v %v", digests, err)
	}
	chunkKey := Target{}.key("chunks", digests[0])

	// An older snapshot locked the chunk for 2 days; the new snapshot asks for 30.
	older := Target{Bucket: "b", ObjectLockDays: 2}
	b := newFakeBucket()
	if err := pushSnapshot(ctx, b, cs, older, snapDir, "host", "node1", "old", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	before := b.retain[chunkKey]

	newer := Target{Bucket: "b", ObjectLockDays: 30}
	res := &PushResult{}
	if err := pushSnapshot(ctx, b, cs, newer, snapDir, "host", "node1", "new", res); err != nil {
		t.Fatal(err)
	}
	if res.ChunksSkipped != 1 {
		t.Fatalf("chunk should have been reused, got %+v", res)
	}
	if want := time.Now().UTC().AddDate(0, 0, 29); b.retain[chunkKey].Before(want) {
		t.Errorf("shared chunk retention %v was not extended to the newer snapshot's lock (before: %v)", b.retain[chunkKey], before)
	}

	// A shorter lock afterwards must not pull the date back in.
	long := b.retain[chunkKey]
	if err := pushSnapshot(ctx, b, cs, older, snapDir, "host", "node1", "third", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	if !b.retain[chunkKey].Equal(long) {
		t.Errorf("retention shortened from %v to %v", long, b.retain[chunkKey])
	}
}
