package cloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const (
	sealedPathFormat = chunkfmt.PathFormatSealed
	sealedHeaderName = chunkfmt.SealHeaderFile
	sealedIndexName  = chunkfmt.SealIndexFile
)

func TestCloudPushAndRestorePreservesSealedBackup(t *testing.T) {
	tgt := Target{Bucket: "b", Prefix: "ebs"}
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

	pieces := [][]byte{
		[]byte("sealed-cloud-piece-one"),
		[]byte("sealed-cloud-piece-two"),
	}
	var entries []chunkfmt.DynamicEntry
	var digests []string
	var off uint64
	for _, p := range pieces {
		sum := sha256.Sum256(p)
		dig := hex.EncodeToString(sum[:])
		if _, err := cs.PutChunk(dig, p); err != nil {
			t.Fatal(err)
		}
		off += uint64(len(p))
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: off, Digest: sum})
		digests = append(digests, dig)
	}
	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, entries); err != nil {
		t.Fatal(err)
	}

	bt := time.Date(2026, 12, 2, 4, 5, 6, 0, time.UTC)
	ts := bt.Format(snapTimeFmt)
	snapDir := filepath.Join(srcDir, "host", "vault", ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantFiles := map[string][]byte{
		sealedHeaderName:         []byte(`{"format":"ebs-sealed-v1"}`),
		"seal-archive-0001.blob": []byte("sealed-archive-cloud-1"),
		sealedIndexName:          didxBuf.Bytes(),
	}
	for name, data := range wantFiles {
		if err := os.WriteFile(filepath.Join(snapDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := chunkfmt.BuildManifest(snapDir, "host", "vault", bt, int64(len(pieces)))
	if err != nil {
		t.Fatal(err)
	}
	m.PathFormat = sealedPathFormat
	m.Encrypted = true
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	bucket := newFakeBucket()
	pushRes := &PushResult{}
	if err := pushSnapshot(context.Background(), bucket, cs, tgt, snapDir, "host", "vault", ts, pushRes); err != nil {
		t.Fatalf("pushSnapshot: %v", err)
	}
	if pushRes.ChunksPushed != 2 {
		t.Fatalf("ChunksPushed = %d, want 2", pushRes.ChunksPushed)
	}
	// Verify seal\pieces.didx survived into the bucket object key and index.json went up last.
	idxKey := tgt.key("host", "vault", ts, sealedIndexName)
	if _, ok := bucket.objects[idxKey]; !ok {
		t.Fatalf("bucket missing key %q", idxKey)
	}
	if last := bucket.puts[len(bucket.puts)-1]; last != tgt.key("host", "vault", ts, manifestName) {
		t.Fatalf("last uploaded object = %q, want manifest", last)
	}

	// Restore from cloud onto a fresh datastore.
	freshDir := t.TempDir()
	impRes, err := importDatastore(context.Background(), bucket, freshDir, tgt, mk, nil)
	if err != nil {
		t.Fatalf("importDatastore: %v", err)
	}
	if impRes.SnapshotsImported != 1 || impRes.ChunksImported != 2 || len(impRes.Errors) != 0 {
		t.Fatalf("import result = %+v", impRes)
	}

	restoredSnap := filepath.Join(freshDir, "host", "vault", ts)
	rm, err := chunkfmt.ReadManifest(restoredSnap)
	if err != nil {
		t.Fatalf("restored ReadManifest: %v", err)
	}
	if rm.PathFormat != sealedPathFormat {
		t.Fatalf("restored PathFormat = %d, want %d", rm.PathFormat, sealedPathFormat)
	}
	if err := chunkfmt.VerifyManifestSignature(rm, mk.HMACKey()); err != nil {
		t.Fatalf("restored manifest signature invalid: %v", err)
	}
	for name, want := range wantFiles {
		got, err := os.ReadFile(filepath.Join(restoredSnap, name))
		if err != nil {
			t.Fatalf("restored %s missing: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("restored %s bytes differ", name)
		}
	}
	freshCS, err := bkp.NewEncryptedChunkStore(freshDir)
	if err != nil {
		t.Fatal(err)
	}
	for i, dig := range digests {
		got, err := freshCS.GetChunkVerified(dig)
		if err != nil {
			t.Fatalf("restored chunk %d verify failed: %v", i, err)
		}
		if !bytes.Equal(got, pieces[i]) {
			t.Errorf("restored chunk %d mismatch", i)
		}
	}
}
