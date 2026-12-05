package cloud

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Bringing a cloud copy back (EBS-212). A new server gets an empty datastore,
// the owner gives it the recovery key they saved, and the import pulls every
// snapshot from the bucket into it. Nothing from the bucket is trusted: each
// manifest must carry a valid signature under the key, each file must match
// the manifest's checksum, and each chunk must decrypt and hash to its name.

// ErrWrongKey means the recovery key did not sign the backups in the bucket.
var ErrWrongKey = errors.New("this recovery key does not belong to the backups in this cloud target")

// ErrUnsigned means the backups in the bucket carry no signatures, so no key
// can be checked against them: they predate signed, encrypted backups.
var ErrUnsigned = errors.New("the backups in this cloud target were made before backups were signed and encrypted, so they cannot be restored with a recovery key")

// ImportResult reports what an import did.
type ImportResult struct {
	SnapshotsImported int      `json:"snapshots_imported"`
	SnapshotsSkipped  int      `json:"snapshots_skipped"`
	ChunksImported    int      `json:"chunks_imported"`
	ChunksSkipped     int      `json:"chunks_skipped"`
	BytesImported     int64    `json:"bytes_imported"`
	Errors            []string `json:"errors"`
}

// objectReader is what an import needs from a bucket; tests use a fake.
type objectReader interface {
	ListKeys(ctx context.Context, prefix string) ([]string, error)
	Get(ctx context.Context, key string) ([]byte, error)
}

// maxObject bounds one download: index files are capped at 128 MiB on upload.
const maxObject = 256 << 20

type minioReader struct {
	c      *minio.Client
	bucket string
}

func (r minioReader) ListKeys(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	for o := range r.c.ListObjects(ctx, r.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if o.Err != nil {
			return nil, o.Err
		}
		keys = append(keys, o.Key)
	}
	return keys, nil
}

func (r minioReader) Get(ctx context.Context, key string) ([]byte, error) {
	o, err := r.c.GetObject(ctx, r.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	defer o.Close()
	data, err := io.ReadAll(io.LimitReader(o, maxObject+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxObject {
		return nil, fmt.Errorf("%s is larger than %d MiB", key, maxObject>>20)
	}
	return data, nil
}

// ImportDatastore brings every snapshot in the cloud target into the datastore
// at localPath, using the owner's recovery key. Snapshots already present are
// skipped, so an interrupted import can simply be run again.
func ImportDatastore(ctx context.Context, localPath string, t Target, mk chunkfmt.MasterKey, onProgress func(cur, total int, stage string)) (*ImportResult, error) {
	c, err := newClient(t)
	if err != nil {
		return nil, err
	}
	if ok, berr := c.BucketExists(ctx, t.Bucket); berr != nil || !ok {
		if berr != nil {
			return nil, fmt.Errorf("reach bucket %q: %w", t.Bucket, berr)
		}
		return nil, fmt.Errorf("bucket %q not found", t.Bucket)
	}
	return importDatastore(ctx, minioReader{c, t.Bucket}, localPath, t, mk, onProgress)
}

var (
	snapTypes   = map[string]bool{"vm": true, "ct": true, "host": true}
	snapIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	snapTimeFmt = "2006-01-02T15:04:05Z"
)

// safeFileName mirrors the upload handler's rule for a snapshot file name.
func safeFileName(name string) bool {
	return name != "" && filepath.Base(name) == name && !strings.Contains(name, "..")
}

type cloudSnap struct{ typ, id, ts string }

func (s cloudSnap) String() string { return s.typ + "/" + s.id + " @ " + s.ts }

func importDatastore(ctx context.Context, r objectReader, localPath string, t Target, mk chunkfmt.MasterKey, onProgress func(cur, total int, stage string)) (*ImportResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	// A datastore that already holds a different key cannot take these
	// chunks: its own were encrypted with that key.
	if have, err := chunkfmt.LoadMasterKey(localPath); err == nil && !chunkfmt.EqualKeys(have, mk) {
		return nil, chunkfmt.ErrKeyMismatch
	}

	report(0, 0, "listing the cloud copy")
	snaps, err := listSnapshots(ctx, r, t)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, fmt.Errorf("no backups found in bucket %q under %q", t.Bucket, t.key())
	}

	cs := bkp.NewChunkStore(localPath)
	if !cs.IsInitialized() {
		if err := cs.Init(); err != nil {
			return nil, fmt.Errorf("init chunk store: %w", err)
		}
	}
	cs.SetEncryptionKey(mk.EncryptionKey())

	// Prove the key against the cloud copy before anything is written: any one
	// manifest that verifies will do, so a single damaged snapshot cannot make
	// a right key look wrong. Then save the key, so no chunk is ever stored in
	// this datastore without it.
	if err := checkKey(ctx, r, t, mk, snaps); err != nil {
		return nil, err
	}
	if err := chunkfmt.InstallMasterKey(localPath, mk); err != nil {
		return nil, fmt.Errorf("save the recovery key in the datastore: %w", err)
	}

	result := &ImportResult{}
	for i, s := range snaps {
		report(i, len(snaps), s.String())
		final := filepath.Join(localPath, s.typ, s.id, s.ts)
		if _, err := os.Stat(filepath.Join(final, manifestName)); err == nil {
			// Already here: skipped only if it is this key's, so a rerun
			// never counts a damaged or foreign snapshot as restored.
			if m, merr := chunkfmt.ReadManifest(final); merr == nil && chunkfmt.VerifyManifestSignature(m, mk.HMACKey()) == nil {
				result.SnapshotsSkipped++
			} else {
				result.Errors = append(result.Errors, fmt.Sprintf("%s: a snapshot already in this datastore does not verify under this key; restore into a new, empty datastore", s))
			}
			continue
		}
		if err := importSnapshot(ctx, r, cs, t, mk, s, localPath, final, result); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", s, err))
			continue
		}
		result.SnapshotsImported++
	}
	report(len(snaps), len(snaps), "done")
	return result, nil
}

// listSnapshots returns the snapshots whose manifest is in the bucket, sorted.
func listSnapshots(ctx context.Context, r objectReader, t Target) ([]cloudSnap, error) {
	root := t.key()
	if root != "" {
		root += "/"
	}
	keys, err := r.ListKeys(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("list bucket: %w", err)
	}
	var snaps []cloudSnap
	for _, k := range keys {
		parts := strings.Split(strings.TrimPrefix(k, root), "/")
		if len(parts) != 4 || parts[3] != manifestName || !snapTypes[parts[0]] || !snapIDRe.MatchString(parts[1]) {
			continue
		}
		if _, err := time.Parse(snapTimeFmt, parts[2]); err != nil {
			continue
		}
		snaps = append(snaps, cloudSnap{parts[0], parts[1], parts[2]})
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].String() < snaps[j].String() })
	return snaps, nil
}

// checkKey reports ErrWrongKey unless at least one snapshot's manifest in the
// bucket carries a valid signature under mk.
func checkKey(ctx context.Context, r objectReader, t Target, mk chunkfmt.MasterKey, snaps []cloudSnap) error {
	// The prefix names the key its backups were made with: a different key is
	// wrong before any manifest is read.
	if owner, err := r.Get(ctx, t.key(ownerName)); err == nil && strings.TrimSpace(string(owner)) != keyFingerprint(mk) {
		return ErrWrongKey
	}
	var readErr error
	read, signed, damaged := 0, 0, 0
	for _, s := range snaps {
		data, err := r.Get(ctx, t.key(s.typ, s.id, s.ts, manifestName))
		if err != nil {
			readErr = err
			continue
		}
		read++
		var m chunkfmt.Manifest
		if json.Unmarshal(data, &m) != nil {
			damaged++
			continue
		}
		if m.Signature == "" {
			continue
		}
		signed++
		if chunkfmt.VerifyManifestSignature(&m, mk.HMACKey()) == nil {
			return nil
		}
	}
	if damaged > 0 && signed == 0 && readErr == nil {
		return fmt.Errorf("%d of %d manifests in the cloud copy are damaged and none of the rest verifies", damaged, read)
	}
	if read > 0 && signed == 0 && readErr == nil {
		return ErrUnsigned
	}
	// A manifest that could not be read was never checked against the key, so
	// "wrong key" would be a guess: report the read failure instead.
	if readErr != nil {
		return fmt.Errorf("read the backups in the cloud target (%d of %d manifests read): %w", read, len(snaps), readErr)
	}
	return ErrWrongKey
}

// importSnapshot downloads one snapshot into a staging folder, checks it, pulls
// its chunks, and only then moves it into place, so index.json appears last.
func importSnapshot(ctx context.Context, r objectReader, cs *bkp.ChunkStore, t Target, mk chunkfmt.MasterKey, s cloudSnap, localPath, final string, result *ImportResult) error {
	stage, err := stagingDir(localPath)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	fetch := func(name string) ([]byte, error) {
		data, err := r.Get(ctx, t.key(s.typ, s.id, s.ts, name))
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", name, err)
		}
		return data, os.WriteFile(filepath.Join(stage, name), data, 0600)
	}
	// The manifest first: only what it lists, and what its signature covers,
	// is brought in.
	if _, err := fetch(manifestName); err != nil {
		return err
	}
	m, err := chunkfmt.ReadManifest(stage)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	if m.Signature == "" {
		return errors.New("manifest is not signed, so the key cannot be checked")
	}
	if !m.Encrypted {
		return errors.New("made before backups were encrypted, so it cannot be restored with a recovery key")
	}
	if err := chunkfmt.VerifyManifestSignature(m, mk.HMACKey()); err != nil {
		return errors.New("manifest signature does not verify: damaged in the bucket, or made with another key")
	}
	if m.BackupType != s.typ || m.BackupID != s.id || m.BackupTime.UTC().Format(snapTimeFmt) != s.ts {
		return fmt.Errorf("manifest names %s/%s @ %s, not the folder it is in", m.BackupType, m.BackupID, m.BackupTime.UTC().Format(snapTimeFmt))
	}
	for _, f := range m.Files {
		if !safeFileName(f.Filename) || f.Filename == manifestName {
			return fmt.Errorf("manifest lists an unexpected file %q", f.Filename)
		}
		data, err := fetch(f.Filename)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != f.CSum {
			return fmt.Errorf("%s does not match its checksum in the manifest", f.Filename)
		}
	}

	digests, err := bkp.SnapshotDigests(stage)
	if err != nil {
		return fmt.Errorf("read indexes: %w", err)
	}
	for _, d := range digests {
		if cs.HasChunk(d) {
			// A chunk already here is kept only if it opens and hashes to its
			// name; a damaged one is fetched again from the bucket.
			if cs.VerifyChunk(d) == nil {
				result.ChunksSkipped++
				continue
			}
			if err := cs.DeleteChunk(d); err != nil {
				return fmt.Errorf("replace damaged chunk %s: %w", d[:12], err)
			}
		}
		data, err := r.Get(ctx, t.key("chunks", d))
		if err != nil {
			return fmt.Errorf("download chunk %s: %w", d[:12], err)
		}
		if _, err := cs.PutChunkStoredVerified(d, data); err != nil {
			return fmt.Errorf("chunk %s: %w", d[:12], err)
		}
		result.ChunksImported++
		result.BytesImported += int64(len(data))
	}

	// Counted before the first change outside the staging folder (EBS-189).
	bkp.MarkChanged(localPath)
	if err := os.MkdirAll(filepath.Dir(final), 0700); err != nil {
		return err
	}
	// Date the snapshot by when the backup was made, not when it was
	// restored: the dashboard's "last backup" reads the folder's time.
	bt := m.BackupTime
	_ = os.Chtimes(filepath.Join(stage, manifestName), bt, bt)
	_ = os.Chtimes(stage, bt, bt)
	if err := os.Rename(stage, final); err != nil {
		return fmt.Errorf("move snapshot into place: %w", err)
	}
	// Again now it is in place: a verify that listed the datastore between
	// the first mark and here did not see this backup.
	bkp.MarkChanged(localPath)
	bkp.NoteSnapshotPublished(localPath, final)
	return nil
}

// stagingDir makes a private folder inside the datastore, on the same disk, so
// the finished snapshot can be renamed into place.
func stagingDir(localPath string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(localPath, ".import", hex.EncodeToString(b[:]))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}
