package cloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// TestB2RoundTrip is a live integration test against a real S3/B2 bucket. It is
// skipped unless EBS_B2_KEYID is set. Env: EBS_B2_KEYID, EBS_B2_APPKEY,
// EBS_B2_BUCKET, EBS_B2_ENDPOINT, EBS_B2_REGION.
func TestB2RoundTrip(t *testing.T) {
	if os.Getenv("EBS_B2_KEYID") == "" {
		t.Skip("set EBS_B2_KEYID/APPKEY/BUCKET/ENDPOINT/REGION to run the live B2 test")
	}
	ctx := context.Background()
	prefix := "ebs-clt-test/run-" + hex.EncodeToString([]byte(time.Now().Format("150405")))
	base := Target{
		Endpoint:    os.Getenv("EBS_B2_ENDPOINT"),
		Bucket:      os.Getenv("EBS_B2_BUCKET"),
		Region:      os.Getenv("EBS_B2_REGION"),
		AccessKeyID: os.Getenv("EBS_B2_KEYID"),
		SecretKey:   os.Getenv("EBS_B2_APPKEY"),
		Prefix:      prefix,
		UseSSL:      true,
	}

	if err := Check(ctx, base); err != nil {
		t.Fatalf("bucket check failed: %v", err)
	}

	// Build a real local datastore: 2 chunks + a binary .fidx + a manifest.
	dir := t.TempDir()
	cs := bkp.NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	chunkA := []byte("cloud round-trip chunk A — offsite immutable")
	chunkB := []byte("cloud round-trip chunk B — backblaze b2 test")
	dA := sha256.Sum256(chunkA)
	dB := sha256.Sum256(chunkB)
	if _, err := cs.PutChunk(hex.EncodeToString(dA[:]), chunkA); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PutChunk(hex.EncodeToString(dB[:]), chunkB); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(dir, "host", "node1", "2026-06-06T00:00:00Z")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var fidx bytes.Buffer
	if err := bkp.WriteFixedIndex(&fidx, uint64(len(chunkA))*2, uint64(len(chunkA)), [][32]byte{dA, dB}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "disk.fidx"), fidx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fidx.Bytes())
	m := &chunkfmt.Manifest{BackupType: "host", BackupID: "node1", BackupTime: time.Date(2026, 6, 6, 0, 0, 0, 0, time.UTC),
		Files: []chunkfmt.ManifestFile{{Filename: "disk.fidx", Size: int64(fidx.Len()), CSum: hex.EncodeToString(sum[:])}}}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	mc, _ := newClient(base)

	// --- Push (no lock), restore round-trip, dedup ---
	res, err := PushDatastore(ctx, dir, base, nil)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	t.Logf("push result: %+v", res)
	if res.SnapshotsPushed != 1 || res.ChunksPushed != 2 {
		t.Fatalf("want 1 snapshot/2 chunks pushed, got %+v", res)
	}
	got, err := FetchChunk(ctx, base, hex.EncodeToString(dA[:]))
	if err != nil {
		t.Fatalf("fetch chunk back: %v", err)
	}
	localRaw, _ := cs.GetChunkEncrypted(hex.EncodeToString(dA[:]))
	if !bytes.Equal(got, localRaw) {
		t.Errorf("restored chunk bytes differ from local (encryption/integrity broken)")
	}
	res2, err := PushDatastore(ctx, dir, base, nil)
	if err != nil {
		t.Fatalf("re-push: %v", err)
	}
	if res2.SnapshotsPushed != 0 || res2.ChunksPushed != 0 || res2.SnapshotsSkipped != 1 {
		t.Errorf("re-push should dedup everything, got %+v", res2)
	}
	cleanupPrefix(ctx, t, mc, base.Bucket, prefix) // no-lock objects are deletable

	// --- Object-Lock: either the bucket supports it (verify retention) or we
	// get a clear pre-flight error (the bucket isn't Object-Lock-enabled). ---
	lockBase := base
	lockBase.Prefix = "ebs-objectlock-test/run-" + hex.EncodeToString([]byte(time.Now().Format("150405")))
	lockBase.ObjectLockDays = 1
	_, lerr := PushDatastore(ctx, dir, lockBase, nil)
	if lerr == nil {
		chunkKey := lockBase.key("chunks", hex.EncodeToString(dA[:]))
		mode, until, gerr := mc.GetObjectRetention(ctx, lockBase.Bucket, chunkKey, "")
		if gerr != nil || mode == nil || *mode != minio.Compliance || until == nil {
			t.Fatalf("OL push succeeded but retention not set: mode=%v until=%v err=%v", mode, until, gerr)
		}
		t.Logf("OBJECT LOCK VERIFIED: chunk %s locked (mode=%v until=%v)", hex.EncodeToString(dA[:])[:12], *mode, until)
	} else {
		if !strings.Contains(lerr.Error(), "Object Lock") {
			t.Fatalf("expected a clear Object-Lock pre-flight error, got: %v", lerr)
		}
		t.Logf("Object Lock not enabled on bucket %q — pre-flight guard works: %v", lockBase.Bucket, lerr)
	}
}

func cleanupPrefix(ctx context.Context, t *testing.T, mc *minio.Client, bucket, prefix string) {
	t.Helper()
	for obj := range mc.ListObjects(ctx, bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if obj.Err != nil {
			continue
		}
		if err := mc.RemoveObject(ctx, bucket, obj.Key, minio.RemoveObjectOptions{}); err != nil {
			t.Logf("cleanup %s: %v", obj.Key, err)
		}
	}
}
