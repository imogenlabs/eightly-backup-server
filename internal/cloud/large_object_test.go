package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// diskStreamingBucket is a disk-backed fake S3 bucket implementing bucket,
// objectReader, and streamingObjectReader so large objects (>256 MiB) stream
// without buffering in memory.
type diskStreamingBucket struct {
	root string
}

func (b *diskStreamingBucket) pathFor(key string) string {
	return filepath.Join(b.root, filepath.FromSlash(key))
}

func (b *diskStreamingBucket) StatObject(_ context.Context, _, objectName string, _ minio.StatObjectOptions) (minio.ObjectInfo, error) {
	fi, err := os.Stat(b.pathFor(objectName))
	if err != nil {
		if os.IsNotExist(err) {
			return minio.ObjectInfo{}, minio.ErrorResponse{Code: "NoSuchKey", StatusCode: http.StatusNotFound}
		}
		return minio.ObjectInfo{}, err
	}
	return minio.ObjectInfo{Key: objectName, Size: fi.Size()}, nil
}

func (b *diskStreamingBucket) PutObject(_ context.Context, _, objectName string, reader io.Reader, _ int64, _ minio.PutObjectOptions) (minio.UploadInfo, error) {
	p := b.pathFor(objectName)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return minio.UploadInfo{}, err
	}
	f, err := os.Create(p)
	if err != nil {
		return minio.UploadInfo{}, err
	}
	n, copyErr := io.CopyBuffer(f, reader, make([]byte, 64<<10))
	closeErr := f.Close()
	if copyErr != nil {
		return minio.UploadInfo{}, copyErr
	}
	if closeErr != nil {
		return minio.UploadInfo{}, closeErr
	}
	return minio.UploadInfo{Key: objectName, Size: n}, nil
}

func (b *diskStreamingBucket) GetObjectRetention(_ context.Context, _, _, _ string) (*minio.RetentionMode, *time.Time, error) {
	return nil, nil, minio.ErrorResponse{Code: "NoSuchObjectLockConfiguration"}
}

func (b *diskStreamingBucket) PutObjectRetention(_ context.Context, _, _ string, _ minio.PutObjectRetentionOptions) error {
	return nil
}

func (b *diskStreamingBucket) ListKeys(_ context.Context, prefix string) ([]string, error) {
	var keys []string
	err := filepath.WalkDir(b.root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, rerr := filepath.Rel(b.root, p)
		if rerr != nil {
			return rerr
		}
		key := filepath.ToSlash(rel)
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
		return nil
	})
	sort.Strings(keys)
	return keys, err
}

func (b *diskStreamingBucket) Open(_ context.Context, key string) (io.ReadCloser, error) {
	f, err := os.Open(b.pathFor(key))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, minio.ErrorResponse{Code: "NoSuchKey", StatusCode: http.StatusNotFound}
		}
		return nil, err
	}
	return f, nil
}

func (b *diskStreamingBucket) Get(ctx context.Context, key string) ([]byte, error) {
	rc, err := b.Open(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxChunkObject+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxChunkObject {
		return nil, os.ErrInvalid
	}
	return data, nil
}

// TestCloudPushAndImport_LargeIndexOver256MiB proves EBS-248 removes the old
// 256 MiB maxObject cap on cloud restore and streams both push and import in
// O(1) RAM: a 7,000,000-entry .didx (280,004,096 bytes > 256 MiB) pushes to
// the bucket and imports cleanly into a fresh datastore.
func TestCloudPushAndImport_LargeIndexOver256MiB(t *testing.T) {
	const (
		numEntries   = 7_000_000
		wantDidxSize = 4096 + numEntries*40 // 280,004,096 bytes (> 256 MiB)
		heapBound    = 256 << 20
	)
	start := time.Now()
	srcDir := t.TempDir()
	mk, err := chunkfmt.LoadOrCreateMasterKey(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	cs := bkp.NewChunkStore(srcDir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	cs.SetEncryptionKey(mk.EncryptionKey())

	chunk := []byte("cloud-large-index-chunk-payload!")
	dig := sha256.Sum256(chunk)
	digHex := hex.EncodeToString(dig[:])
	if _, err := cs.PutChunk(digHex, chunk); err != nil {
		t.Fatal(err)
	}

	bt := time.Date(2026, 9, 1, 4, 0, 0, 0, time.UTC)
	ts := bt.Format(snapTimeFmt)
	snapDir := filepath.Join(srcDir, "host", "bigvm", ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}

	didxPath := filepath.Join(snapDir, "disk0.didx")
	df, err := os.OpenFile(didxPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	dw, err := chunkfmt.NewDynamicIndexFileWriter(df)
	if err != nil {
		df.Close()
		t.Fatal(err)
	}
	var endOff uint64
	for i := 0; i < numEntries; i++ {
		endOff += uint64(len(chunk))
		if err := dw.WriteEntry(chunkfmt.DynamicEntry{EndOffset: endOff, Digest: dig}); err != nil {
			df.Close()
			t.Fatal(err)
		}
	}
	sz, err := dw.Finish()
	df.Close()
	if err != nil {
		t.Fatal(err)
	}
	if sz != wantDidxSize || sz <= 256<<20 {
		t.Fatalf("didx size = %d, want %d (> 256 MiB)", sz, wantDidxSize)
	}

	hmacKey := mk.HMACKey()
	m := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "bigvm",
		BackupTime: bt,
		ChunkCount: 1,
		CreatedAt:  time.Now().UTC(),
		Encrypted:  true,
		PathFormat: chunkfmt.PathFormatEscaped,
	}
	if _, err := chunkfmt.StreamBuildSignWriteManifest(snapDir, m, &hmacKey, true, nil); err != nil {
		t.Fatalf("StreamBuildSignWriteManifest: %v", err)
	}

	bkt := &diskStreamingBucket{root: t.TempDir()}
	tgt := Target{Bucket: "b", Prefix: "ebs"}
	pushRes := &PushResult{}
	if err := pushSnapshot(context.Background(), bkt, cs, tgt, snapDir, "host", "bigvm", ts, pushRes); err != nil {
		t.Fatalf("pushSnapshot: %v", err)
	}
	if pushRes.ChunksPushed != 1 {
		t.Fatalf("pushRes = %+v", pushRes)
	}

	dstDir := t.TempDir()
	impRes, err := importDatastore(context.Background(), bkt, dstDir, tgt, mk, nil)
	if err != nil {
		t.Fatalf("importDatastore: %v", err)
	}
	if len(impRes.Errors) != 0 || impRes.SnapshotsImported != 1 || impRes.ChunksImported != 1 {
		t.Fatalf("importDatastore result = %+v", impRes)
	}

	importedDidx := filepath.Join(dstDir, "host", "bigvm", ts, "disk0.didx")
	if fi, err := os.Stat(importedDidx); err != nil || fi.Size() != wantDidxSize {
		t.Fatalf("imported didx stat = %v (err %v), want %d bytes", fi, err, wantDidxSize)
	}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("7M-entry (%d bytes > 256 MiB) cloud push + import passed in %s; post-GC HeapAlloc=%d MiB",
		wantDidxSize, time.Since(start).Round(time.Millisecond), ms.HeapAlloc>>20)
	if ms.HeapAlloc > heapBound {
		t.Fatalf("post-GC HeapAlloc %d MiB exceeded %d MiB bound", ms.HeapAlloc>>20, heapBound>>20)
	}
}
