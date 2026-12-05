package cloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func (f *fakeBucket) ListKeys(_ context.Context, prefix string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var keys []string
	for k := range f.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (f *fakeBucket) Get(_ context.Context, key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failGet || key == f.failGetKey {
		return nil, errors.New("injected read failure")
	}
	b, ok := f.objects[key]
	if !ok {
		return nil, minio.ErrorResponse{Code: "NoSuchKey", StatusCode: http.StatusNotFound}
	}
	return append([]byte(nil), b...), nil
}

// signedSnapshot builds an encrypted datastore holding one signed snapshot,
// pushes it to a fake bucket, and returns the bucket, the key and the chunk.
func signedSnapshot(t *testing.T, tgt Target) (*fakeBucket, chunkfmt.MasterKey, []byte) {
	t.Helper()
	dir := t.TempDir()
	mk, err := chunkfmt.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs := bkp.NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	cs.SetEncryptionKey(mk.EncryptionKey())
	chunk := []byte("the only copy of something that matters")
	d := sha256.Sum256(chunk)
	if _, err := cs.PutChunk(hex.EncodeToString(d[:]), chunk); err != nil {
		t.Fatal(err)
	}
	bt := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	snapDir := filepath.Join(dir, "host", "node1", bt.Format(snapTimeFmt))
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var idx bytes.Buffer
	if err := bkp.WriteFixedIndex(&idx, uint64(len(chunk)), uint64(len(chunk)), [][32]byte{d}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "disk.fidx"), idx.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := chunkfmt.BuildManifest(snapDir, "host", "node1", bt, 1)
	if err != nil {
		t.Fatal(err)
	}
	m.Encrypted = true
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	b := newFakeBucket()
	if err := pushSnapshot(context.Background(), b, cs, tgt, snapDir, "host", "node1", bt.Format(snapTimeFmt), &PushResult{}); err != nil {
		t.Fatal(err)
	}
	return b, mk, chunk
}

func TestImportBringsACloudCopyBackOntoANewServer(t *testing.T) {
	tgt := Target{Bucket: "b", Prefix: "ebs"}
	b, mk, chunk := signedSnapshot(t, tgt)
	fresh := t.TempDir()

	res, err := importDatastore(context.Background(), b, fresh, tgt, mk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsImported != 1 || res.ChunksImported != 1 || len(res.Errors) != 0 {
		t.Fatalf("result %+v", res)
	}
	snap := filepath.Join(fresh, "host", "node1", "2026-12-01T03:00:00Z")
	m, err := chunkfmt.ReadManifest(snap)
	if err != nil {
		t.Fatalf("no manifest on the new server: %v", err)
	}
	if err := chunkfmt.VerifyManifestSignature(m, mk.HMACKey()); err != nil {
		t.Fatalf("imported manifest does not verify: %v", err)
	}
	cs, err := bkp.NewEncryptedChunkStore(fresh)
	if err != nil {
		t.Fatal(err)
	}
	digests, _ := bkp.SnapshotDigests(snap)
	got, err := cs.GetChunk(digests[0])
	if err != nil || !bytes.Equal(got, chunk) {
		t.Fatalf("chunk on the new server: %q, %v", got, err)
	}
	have, err := chunkfmt.LoadMasterKey(fresh)
	if err != nil || !chunkfmt.EqualKeys(have, mk) {
		t.Fatalf("recovery key not installed: %v", err)
	}
	if st, err := os.Stat(snap); err != nil || !st.ModTime().Equal(m.BackupTime) {
		t.Fatalf("restored snapshot dated %v, want its backup time %s (err %v)", st.ModTime(), m.BackupTime, err)
	}
	if _, err := os.Stat(filepath.Join(fresh, ".import")); err == nil {
		entries, _ := os.ReadDir(filepath.Join(fresh, ".import"))
		if len(entries) != 0 {
			t.Fatalf("staging folders left behind: %d", len(entries))
		}
	}

	// Running it again is safe and does nothing.
	res, err = importDatastore(context.Background(), b, fresh, tgt, mk, nil)
	if err != nil || res.SnapshotsSkipped != 1 || res.SnapshotsImported != 0 {
		t.Fatalf("second import: %+v %v", res, err)
	}
}

func TestImportRefusesTheWrongKey(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, _, _ := signedSnapshot(t, tgt)
	wrong, _ := chunkfmt.GenerateMasterKey()
	fresh := t.TempDir()

	if _, err := importDatastore(context.Background(), b, fresh, tgt, wrong, nil); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("want ErrWrongKey, got %v", err)
	}
	if chunkfmt.MasterKeyExists(fresh) {
		t.Fatal("a wrong key was saved into the datastore")
	}
	if _, err := os.Stat(filepath.Join(fresh, "host")); err == nil {
		t.Fatal("a snapshot was brought in with the wrong key")
	}
}

func TestImportRefusesADatastoreWithAnotherKey(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, mk, _ := signedSnapshot(t, tgt)
	other := t.TempDir()
	if _, err := chunkfmt.LoadOrCreateMasterKey(other); err != nil {
		t.Fatal(err)
	}
	if _, err := importDatastore(context.Background(), b, other, tgt, mk, nil); !errors.Is(err, chunkfmt.ErrKeyMismatch) {
		t.Fatalf("want ErrKeyMismatch, got %v", err)
	}
}

func TestImportRejectsATamperedChunk(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, mk, _ := signedSnapshot(t, tgt)
	for k := range b.objects {
		if strings.HasPrefix(k, "chunks/") {
			b.objects[k] = append(b.objects[k][:len(b.objects[k])-1], b.objects[k][len(b.objects[k])-1]^1)
		}
	}
	fresh := t.TempDir()
	res, err := importDatastore(context.Background(), b, fresh, tgt, mk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsImported != 0 || len(res.Errors) != 1 {
		t.Fatalf("tampered chunk: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(fresh, "host", "node1")); err == nil {
		entries, _ := os.ReadDir(filepath.Join(fresh, "host", "node1"))
		if len(entries) != 0 {
			t.Fatal("a snapshot with a tampered chunk was put in place")
		}
	}
}

func TestRecoveryKeyRoundTrips(t *testing.T) {
	mk, _ := chunkfmt.GenerateMasterKey()
	text := chunkfmt.FormatRecoveryKey("main", mk)
	got, err := chunkfmt.ParseRecoveryKey(text)
	if err != nil || !chunkfmt.EqualKeys(got, mk) {
		t.Fatalf("round trip: %v", err)
	}
	if got, err := chunkfmt.ParseRecoveryKey(strings.ToUpper(hex.EncodeToString(mk[:]))); err != nil || !chunkfmt.EqualKeys(got, mk) {
		t.Fatalf("bare hex: %v", err)
	}
	if _, err := chunkfmt.ParseRecoveryKey("not a key"); err == nil {
		t.Fatal("parsed a key out of nothing")
	}
}

// A damaged snapshot must not make the right key look wrong, nor stop the
// good snapshots coming back (CodeRabbit on #153).
func TestImportSkipsADamagedSnapshotAndKeepsTheRest(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, mk, _ := signedSnapshot(t, tgt)
	good := b.objects[tgt.key("host", "node1", "2026-12-01T03:00:00Z", manifestName)]
	var m chunkfmt.Manifest
	if err := json.Unmarshal(good, &m); err != nil {
		t.Fatal(err)
	}
	m.BackupID = "aaa"
	m.BackupTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // signature no longer matches
	bad, _ := json.Marshal(m)
	// "host/aaa" sorts before "host/node1", so the damaged one is tried first.
	b.objects[tgt.key("host", "aaa", "2026-01-01T00:00:00Z", manifestName)] = bad

	fresh := t.TempDir()
	res, err := importDatastore(context.Background(), b, fresh, tgt, mk, nil)
	if err != nil {
		t.Fatalf("a damaged snapshot stopped the import: %v", err)
	}
	if res.SnapshotsImported != 1 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "host/aaa") {
		t.Fatalf("want the good snapshot back and one error for the damaged one, got %+v", res)
	}
	if !chunkfmt.MasterKeyExists(fresh) {
		t.Fatal("the recovery key was not saved")
	}
}

// A bucket that cannot be read must not be reported as a wrong key
// (CodeRabbit on #153).
func TestImportReportsAnUnreadableBucketAsSuch(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, mk, _ := signedSnapshot(t, tgt)
	b.failGet = true
	_, err := importDatastore(context.Background(), b, t.TempDir(), tgt, mk, nil)
	if err == nil || errors.Is(err, ErrWrongKey) {
		t.Fatalf("unreadable bucket: want a read error, got %v", err)
	}
}

// One manifest unreadable and another that does not verify: still not proof of
// a wrong key (CodeRabbit on #153).
func TestImportDoesNotCallAPartlyReadBucketAWrongKey(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, _, _ := signedSnapshot(t, tgt)
	other, _ := chunkfmt.GenerateMasterKey()
	// node1's manifest reads but does not verify under the other key; zzz's
	// cannot be read at all.
	unreadable := tgt.key("host", "zzz", "2026-01-01T00:00:00Z", manifestName)
	b.objects[unreadable] = []byte("{}")
	b.failGetKey = unreadable
	_, err := importDatastore(context.Background(), b, t.TempDir(), tgt, other, nil)
	if err == nil || errors.Is(err, ErrWrongKey) {
		t.Fatalf("partly unreadable bucket: want a read error, got %v", err)
	}
}

// Copies with no signed manifest at all get their own answer, not "wrong key"
// (CodeRabbit on #153).
func TestImportExplainsUnsignedCopies(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, mk, _ := signedSnapshot(t, tgt)
	key := tgt.key("host", "node1", "2026-12-01T03:00:00Z", manifestName)
	var m chunkfmt.Manifest
	if err := json.Unmarshal(b.objects[key], &m); err != nil {
		t.Fatal(err)
	}
	m.Signature = ""
	b.objects[key], _ = json.Marshal(m)
	if _, err := importDatastore(context.Background(), b, t.TempDir(), tgt, mk, nil); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned copy: want ErrUnsigned, got %v", err)
	}
}

// A prefix belongs to one datastore key: a second datastore is refused, and a
// restore with a key other than the owner's is refused before reading any
// backup (CodeRabbit on #153).
func TestAPrefixBelongsToOneDatastoreKey(t *testing.T) {
	tgt := Target{Bucket: "b", Prefix: "ebs"}
	b, mk, _ := signedSnapshot(t, tgt)
	s := prefixStore{b, b}
	if err := claimPrefix(context.Background(), s, tgt, mk); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if err := claimPrefix(context.Background(), s, tgt, mk); err != nil {
		t.Fatalf("same key again: %v", err)
	}
	other, _ := chunkfmt.GenerateMasterKey()
	if err := claimPrefix(context.Background(), s, tgt, other); !errors.Is(err, ErrPrefixOwned) {
		t.Fatalf("another datastore: want ErrPrefixOwned, got %v", err)
	}
	if _, err := importDatastore(context.Background(), b, t.TempDir(), tgt, other, nil); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("restore with another key: want ErrWrongKey, got %v", err)
	}
	if res, err := importDatastore(context.Background(), b, t.TempDir(), tgt, mk, nil); err != nil || res.SnapshotsImported != 1 {
		t.Fatalf("restore with the owner's key: %+v, %v", res, err)
	}
}

// Manifests that cannot be decoded are reported as damaged, not as old
// unsigned backups (CodeRabbit on #153).
func TestImportReportsDamagedManifests(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, mk, _ := signedSnapshot(t, tgt)
	b.objects[tgt.key("host", "node1", "2026-12-01T03:00:00Z", manifestName)] = []byte("{trunc")
	_, err := importDatastore(context.Background(), b, t.TempDir(), tgt, mk, nil)
	if err == nil || errors.Is(err, ErrUnsigned) || errors.Is(err, ErrWrongKey) || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged manifest: want a 'damaged' error, got %v", err)
	}
}

// A prefix pushed before the marker existed is adopted only by the key its
// backups were made with (CodeRabbit on #153).
func TestAMarkerlessPrefixIsAdoptedOnlyByItsOwnKey(t *testing.T) {
	tgt := Target{Bucket: "b", Prefix: "ebs"}
	b, mk, _ := signedSnapshot(t, tgt)
	other, _ := chunkfmt.GenerateMasterKey()
	if err := claimPrefix(context.Background(), prefixStore{b, b}, tgt, other); !errors.Is(err, ErrPrefixOwned) {
		t.Fatalf("another key on a legacy prefix: want ErrPrefixOwned, got %v", err)
	}
	if _, ok := b.objects[tgt.key(ownerName)]; ok {
		t.Fatal("the other key wrote a marker")
	}
	if err := claimPrefix(context.Background(), prefixStore{b, b}, tgt, mk); err != nil {
		t.Fatalf("the backups' own key: %v", err)
	}
}

// If another writer creates the marker between our read and our write, its
// marker decides (CodeRabbit on #153).
func TestTheFirstMarkerWins(t *testing.T) {
	tgt := Target{Bucket: "b", Prefix: "empty"}
	b := newFakeBucket()
	mk, _ := chunkfmt.GenerateMasterKey()
	other, _ := chunkfmt.GenerateMasterKey()
	b.raceMarker = tgt.key(ownerName)
	b.raceValue = keyFingerprint(other)
	if err := claimPrefix(context.Background(), prefixStore{b, b}, tgt, mk); !errors.Is(err, ErrPrefixOwned) {
		t.Fatalf("lost the race to another key: want ErrPrefixOwned, got %v", err)
	}
}

// A markerless prefix holding backups of two keys is adopted by neither
// (CodeRabbit on #153).
func TestAMixedLegacyPrefixIsAdoptedByNoOne(t *testing.T) {
	tgt := Target{Bucket: "b", Prefix: "ebs"}
	b, mk, _ := signedSnapshot(t, tgt)
	other, _ := chunkfmt.GenerateMasterKey()
	key := tgt.key("host", "node1", "2026-12-01T03:00:00Z", manifestName)
	var m chunkfmt.Manifest
	if err := json.Unmarshal(b.objects[key], &m); err != nil {
		t.Fatal(err)
	}
	m.BackupID = "zzz"
	if err := chunkfmt.SignManifestStruct(&m, other.HMACKey()); err != nil {
		t.Fatal(err)
	}
	b.objects[tgt.key("host", "zzz", "2026-12-01T03:00:00Z", manifestName)], _ = json.Marshal(m)
	for _, k := range []chunkfmt.MasterKey{mk, other} {
		if err := claimPrefix(context.Background(), prefixStore{b, b}, tgt, k); !errors.Is(err, ErrPrefixOwned) {
			t.Fatalf("mixed prefix: want ErrPrefixOwned, got %v", err)
		}
	}
}

// A rerun repairs a damaged local chunk from the bucket instead of trusting
// its presence (CodeRabbit on #153).
func TestImportReplacesADamagedLocalChunk(t *testing.T) {
	tgt := Target{Bucket: "b"}
	b, mk, chunk := signedSnapshot(t, tgt)
	fresh := t.TempDir()
	if _, err := importDatastore(context.Background(), b, fresh, tgt, mk, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := bkp.NewEncryptedChunkStore(fresh)
	if err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(fresh, "host", "node1", "2026-12-01T03:00:00Z")
	digests, _ := bkp.SnapshotDigests(snap)
	// Damage the chunk and drop the snapshot so the rerun imports it again.
	cpath := filepath.Join(fresh, ".chunks", digests[0][:4], digests[0])
	if err := os.WriteFile(cpath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(snap); err != nil {
		t.Fatal(err)
	}
	res, err := importDatastore(context.Background(), b, fresh, tgt, mk, nil)
	if err != nil || res.SnapshotsImported != 1 || res.ChunksImported != 1 {
		t.Fatalf("rerun: %+v, %v", res, err)
	}
	if got, err := cs.GetChunk(digests[0]); err != nil || !bytes.Equal(got, chunk) {
		t.Fatalf("chunk after rerun: %q, %v", got, err)
	}
}
