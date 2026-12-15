// Package cloud pushes an encrypted, deduplicated, optionally Object-Lock-
// immutable copy of a datastore to an S3-compatible bucket (AWS/B2/R2/Wasabi).
// Chunk bytes are uploaded verbatim (already compressed/encrypted on disk), so
// client-side encryption is preserved end to end.
package cloud

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/netguard"
)

// manifestName is the file whose presence in the bucket marks a snapshot complete.
const manifestName = "index.json"

// Target is the connection + policy for one S3-compatible destination.
type Target struct {
	Endpoint       string
	Bucket         string
	Region         string
	AccessKeyID    string
	SecretKey      string
	Prefix         string
	UseSSL         bool
	ObjectLockDays int  // >0 => write objects immutable (COMPLIANCE) for N days
	AllowPrivate   bool // opt-in: permit loopback/RFC1918/link-local endpoints (SSRF guard)
}

type PushResult struct {
	SnapshotsPushed  int `json:"snapshots_pushed"`
	SnapshotsSkipped int `json:"snapshots_skipped"`
	// SnapshotsRepaired counts snapshots already marked complete in the bucket
	// that were missing files and have now been finished (EBS-211).
	SnapshotsRepaired int      `json:"snapshots_repaired"`
	ChunksPushed      int      `json:"chunks_pushed"`
	ChunksSkipped     int      `json:"chunks_skipped"`
	BytesPushed       int64    `json:"bytes_pushed"`
	Errors            []string `json:"errors"`
}

func newClient(t Target) (*minio.Client, error) {
	// SSRF guard: refuse endpoints that resolve to loopback/RFC1918/link-local
	// (incl. the cloud metadata IP) unless the operator opted in.
	if err := netguard.ValidateEndpoint(t.Endpoint, t.AllowPrivate); err != nil {
		return nil, fmt.Errorf("cloud endpoint rejected: %w", err)
	}
	return minio.New(t.Endpoint, &minio.Options{
		Creds:     credentials.NewStaticV4(t.AccessKeyID, t.SecretKey, ""),
		Secure:    t.UseSSL,
		Region:    t.Region,
		Transport: guardedTransport(t.AllowPrivate),
	})
}

// guardedTransport pins outbound connections to validated IPs at dial time,
// closing the DNS-rebinding window between endpoint validation and connect.
func guardedTransport(allowPrivate bool) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = netguard.Dialer(allowPrivate)
	return tr
}

func (t Target) key(parts ...string) string {
	all := append([]string{strings.Trim(t.Prefix, "/")}, parts...)
	var nonEmpty []string
	for _, p := range all {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return strings.Join(nonEmpty, "/")
}

// putOpts returns the upload options for one object. until is the snapshot's
// lock deadline: every object of a snapshot gets the same one, so no chunk it
// needs unlocks before its manifest does (EBS-210).
func (t Target) putOpts(contentType string, until time.Time) minio.PutObjectOptions {
	o := minio.PutObjectOptions{ContentType: contentType}
	if t.ObjectLockDays > 0 {
		o.Mode = minio.Compliance
		o.RetainUntilDate = until
		// S3 refuses a write with Object Lock parameters unless it carries a
		// Content-MD5 or checksum header.
		o.SendContentMd5 = true
	}
	return o
}

// now is the clock lockUntil reads; tests replace it.
var now = time.Now

func (t Target) lockUntil() time.Time {
	return now().UTC().AddDate(0, 0, t.ObjectLockDays)
}

// extendRetention makes sure an existing object stays locked at least until
// `until`. Retention only ever moves later: a chunk shared with an older
// snapshot must not lose the lock that snapshot gave it, and a chunk shared
// with a newer one must not expire before that snapshot's lock does.
func extendRetention(ctx context.Context, c bucket, bucketName, key string, until time.Time) error {
	if _, until0, err := c.GetObjectRetention(ctx, bucketName, key, ""); err == nil && until0 != nil && !until0.Before(until) {
		return nil
	}
	mode := minio.Compliance
	if err := c.PutObjectRetention(ctx, bucketName, key, minio.PutObjectRetentionOptions{Mode: &mode, RetainUntilDate: &until}); err != nil {
		return fmt.Errorf("extend retention: %w", err)
	}
	return nil
}

// Check verifies the bucket is reachable with the given credentials.
func Check(ctx context.Context, t Target) error {
	c, err := newClient(t)
	if err != nil {
		return err
	}
	ok, err := c.BucketExists(ctx, t.Bucket)
	if err != nil {
		return fmt.Errorf("reach bucket %q: %w", t.Bucket, err)
	}
	if !ok {
		return fmt.Errorf("bucket %q not found (create it with Object Lock enabled)", t.Bucket)
	}
	return nil
}

// PushDatastore uploads every local snapshot that the bucket is missing: its
// index/manifest files plus any referenced chunks not already present (HEAD
// dedup), with Object-Lock retention when configured.
func PushDatastore(ctx context.Context, localPath string, t Target, onProgress func(cur, total int, stage string)) (*PushResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "connecting to bucket")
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
	// If immutability is requested, fail fast with a clear message when the
	// bucket can't honor it (Object Lock must be enabled at bucket creation),
	// rather than letting every chunk PUT fail cryptically mid-run.
	if t.ObjectLockDays > 0 {
		if lock, _, _, _, lerr := c.GetObjectLockConfig(ctx, t.Bucket); lerr != nil || lock != "Enabled" {
			return nil, fmt.Errorf("bucket %q does not have Object Lock enabled (required for immutable backups) — use an Object-Lock-enabled bucket or set object lock days to 0", t.Bucket)
		}
	}

	// A prefix holds one datastore's backups. Chunks are named by content, so
	// two datastores (two keys) sharing a prefix would reuse each other's
	// chunks and leave a copy no recovery key can read (EBS-212).
	ps := prefixStore{minioReader{c, t.Bucket}, c}
	switch mk, kerr := chunkfmt.LoadMasterKey(localPath); {
	case kerr == nil:
		if err := claimPrefix(ctx, ps, t, mk); err != nil {
			return nil, err
		}
	case os.IsNotExist(kerr):
		// No key yet (no backups made, or only from before encryption): it
		// may not push into a prefix that names a key.
		if _, err := ps.Get(ctx, t.key(ownerName)); err == nil {
			return nil, ErrPrefixOwned
		} else if !isNotFound(err) {
			return nil, fmt.Errorf("read %s: %w", ownerName, err)
		}
	default:
		return nil, fmt.Errorf("load datastore key: %w", kerr)
	}

	groups, err := ds.ListContent(localPath)
	if err != nil {
		return nil, fmt.Errorf("list datastore: %w", err)
	}
	cs := bkp.NewChunkStore(localPath)

	type snap struct{ typ, id, ts string }
	var work []snap
	for _, g := range groups {
		entries, err := os.ReadDir(filepath.Join(localPath, g.BackupType, g.BackupID))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				work = append(work, snap{g.BackupType, g.BackupID, e.Name()})
			}
		}
	}

	result := &PushResult{}
	total := len(work)
	report(0, total, "pushing to cloud")
	for i, s := range work {
		stage := fmt.Sprintf("%s/%s @ %s", s.typ, s.id, s.ts)
		snapDir := filepath.Join(localPath, s.typ, s.id, s.ts)
		manifestKey := t.key(s.typ, s.id, s.ts, manifestName)
		if _, serr := c.StatObject(ctx, t.Bucket, manifestKey, minio.StatObjectOptions{}); serr == nil {
			switch repaired, rerr := finishSnapshot(ctx, c, t, snapDir, s.typ, s.id, s.ts); {
			case rerr != nil:
				result.Errors = append(result.Errors, fmt.Sprintf("%s: finish incomplete cloud copy: %v", stage, rerr))
			case repaired:
				result.SnapshotsRepaired++
			default:
				result.SnapshotsSkipped++
			}
			report(i+1, total, stage)
			continue
		}
		if err := pushSnapshot(ctx, c, cs, t, snapDir, s.typ, s.id, s.ts, result); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", stage, err))
		} else {
			result.SnapshotsPushed++
		}
		report(i+1, total, stage)
	}
	return result, nil
}

// ownerName is the object at a target's prefix that names the datastore key
// whose backups the prefix holds, as a fingerprint of the key (EBS-212).
const ownerName = ".ebs-datastore-key"

// ErrPrefixOwned means a cloud target's prefix already holds another
// datastore's backups.
var ErrPrefixOwned = errors.New("this cloud target's prefix already holds backups from a different datastore; give each datastore its own prefix")

type prefixWriter interface {
	PutObject(ctx context.Context, bucketName, objectName string, reader io.Reader, objectSize int64, opts minio.PutObjectOptions) (minio.UploadInfo, error)
}

type prefixStore struct {
	objectReader
	w prefixWriter
}

func keyFingerprint(mk chunkfmt.MasterKey) string {
	return chunkfmt.KeyFingerprint(mk.EncryptionKey())
}

// claimPrefix records which datastore key the prefix belongs to, or refuses
// a prefix that belongs to another.
func claimPrefix(ctx context.Context, s prefixStore, t Target, mk chunkfmt.MasterKey) error {
	key := t.key(ownerName)
	want := keyFingerprint(mk)
	owned := func() error {
		have, err := s.Get(ctx, key)
		if err != nil {
			return fmt.Errorf("read %s: %w", ownerName, err)
		}
		if strings.TrimSpace(string(have)) != want {
			return ErrPrefixOwned
		}
		return nil
	}
	if _, err := s.Get(ctx, key); err == nil {
		return owned()
	} else if !isNotFound(err) {
		return fmt.Errorf("read %s: %w", ownerName, err)
	}

	// No marker yet. A prefix that already holds backups (pushed before the
	// marker existed) is adopted only if they verify under this key; backups
	// too old to be signed cannot show whose they are, so they are refused.
	snaps, err := listSnapshots(ctx, s, t)
	if err != nil {
		return err
	}
	if err := allSignedBy(ctx, s, t, mk, snaps); err != nil {
		return err
	}

	// Create the marker only if no one else has: two first pushes at once
	// cannot both win. If another writer got there first, its marker decides.
	opts := minio.PutObjectOptions{ContentType: "text/plain"}
	opts.SetMatchETagExcept("*")
	if _, err := s.w.PutObject(ctx, t.Bucket, key, strings.NewReader(want), int64(len(want)), opts); err != nil {
		r := minio.ToErrorResponse(err)
		switch {
		case r.StatusCode == http.StatusPreconditionFailed || r.Code == "PreconditionFailed":
			return owned()
		case r.StatusCode == http.StatusNotImplemented || r.Code == "NotImplemented":
			// A store without create-only writes: write it plainly, then read
			// back which marker stands.
			if _, err := s.w.PutObject(ctx, t.Bucket, key, strings.NewReader(want), int64(len(want)), minio.PutObjectOptions{ContentType: "text/plain"}); err != nil {
				return fmt.Errorf("write %s: %w", ownerName, err)
			}
			return owned()
		}
		return fmt.Errorf("write %s: %w", ownerName, err)
	}
	return nil
}

// allSignedBy adopts nothing unless every backup already under the prefix
// carries a signature that verifies under mk: one from another key, or one
// too old to be signed, means the prefix is not this datastore's.
func allSignedBy(ctx context.Context, r objectReader, t Target, mk chunkfmt.MasterKey, snaps []cloudSnap) error {
	for _, sn := range snaps {
		signed, verified, damaged, err := inspectRemoteManifest(ctx, r, t.key(sn.typ, sn.id, sn.ts, manifestName), mk.HMACKey())
		if err != nil {
			return fmt.Errorf("read %s: %w", sn, err)
		}
		if damaged {
			return fmt.Errorf("%s: damaged manifest", sn)
		}
		if !signed || !verified {
			return ErrPrefixOwned
		}
	}
	return nil
}

// bucket is the slice of *minio.Client that pushSnapshot needs; tests use a fake.
type bucket interface {
	StatObject(ctx context.Context, bucketName, objectName string, opts minio.StatObjectOptions) (minio.ObjectInfo, error)
	PutObject(ctx context.Context, bucketName, objectName string, reader io.Reader, objectSize int64, opts minio.PutObjectOptions) (minio.UploadInfo, error)
	GetObjectRetention(ctx context.Context, bucketName, objectName, versionID string) (*minio.RetentionMode, *time.Time, error)
	PutObjectRetention(ctx context.Context, bucketName, objectName string, opts minio.PutObjectRetentionOptions) error
}

// putFileStream uploads a local snapshot file directly from disk so even
// multi-hundred-MiB index files or manifests never buffer in RAM (EBS-248).
func putFileStream(ctx context.Context, c bucket, bucketName, key, localFile string, opts minio.PutObjectOptions) error {
	f, err := os.Open(localFile)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	_, err = c.PutObject(ctx, bucketName, key, f, info.Size(), opts)
	return err
}

func pushSnapshot(ctx context.Context, c bucket, cs *bkp.ChunkStore, t Target, snapDir, typ, id, ts string, result *PushResult) error {
	// One deadline for the whole snapshot: reused chunks, new chunks, index
	// files and the manifest all stay locked until the same moment (EBS-210).
	lockUntil := t.lockUntil()

	// Chunks first, streamed from the snapshot's index files, so the manifest
	// (its presence marks the snapshot complete) is only written after all its
	// data is durably uploaded.
	seen := map[[32]byte]struct{}{}
	if err := bkp.StreamSnapshotDigests(snapDir, func(dig string) error {
		var key [32]byte
		if b, derr := hex.DecodeString(dig); derr == nil && len(b) == 32 {
			copy(key[:], b)
		}
		if _, dup := seen[key]; dup {
			return nil
		}
		seen[key] = struct{}{}
		chunkKey := t.key("chunks", dig)
		if _, serr := c.StatObject(ctx, t.Bucket, chunkKey, minio.StatObjectOptions{}); serr == nil {
			if t.ObjectLockDays > 0 {
				if err := extendRetention(ctx, c, t.Bucket, chunkKey, lockUntil); err != nil {
					return fmt.Errorf("chunk %s: %w", dig[:12], err)
				}
			}
			result.ChunksSkipped++
			return nil
		}
		data, rerr := cs.GetChunkEncrypted(dig) // raw on-disk bytes (compressed/encrypted)
		if rerr != nil {
			return fmt.Errorf("read chunk %s: %w", dig[:12], rerr)
		}
		if _, perr := c.PutObject(ctx, t.Bucket, chunkKey, bytes.NewReader(data), int64(len(data)), t.putOpts("application/octet-stream", lockUntil)); perr != nil {
			return fmt.Errorf("upload chunk %s: %w", dig[:12], perr)
		}
		result.ChunksPushed++
		result.BytesPushed += int64(len(data))
		return nil
	}); err != nil {
		return err
	}

	// index.json in the bucket is what marks a snapshot complete, so it goes up
	// last, after every other file has been confirmed. Directory order would put
	// it ahead of root.files.didx and friends.
	opts := t.putOpts("application/octet-stream", lockUntil)
	d, err := os.Open(snapDir)
	if err != nil {
		return err
	}
	hasManifest := false
	for {
		entries, rerr := d.ReadDir(4096)
		for _, e := range entries {
			switch {
			case e.IsDir():
			case e.Name() == manifestName:
				hasManifest = true
			default:
				name := e.Name()
				key := t.key(typ, id, ts, name)
				if perr := putFileStream(ctx, c, t.Bucket, key, filepath.Join(snapDir, name), opts); perr != nil {
					d.Close()
					return fmt.Errorf("upload %s: %w", name, perr)
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			d.Close()
			return rerr
		}
	}
	d.Close()
	if hasManifest {
		key := t.key(typ, id, ts, manifestName)
		if perr := putFileStream(ctx, c, t.Bucket, key, filepath.Join(snapDir, manifestName), opts); perr != nil {
			return fmt.Errorf("upload %s: %w", manifestName, perr)
		}
	}
	return nil
}

// finishSnapshot uploads any of a snapshot's files that the bucket is missing
// although the snapshot's index.json is there, and reports whether it uploaded
// anything. Before v0.1.15 index.json could go up ahead of files that sort
// after it, so a push stopped in between left a snapshot marked complete with
// files missing, and every later push skipped it. Chunks always went up before
// any file, so only the snapshot's own files are checked (EBS-211).
func finishSnapshot(ctx context.Context, c bucket, t Target, snapDir, typ, id, ts string) (bool, error) {
	d, err := os.Open(snapDir)
	if err != nil {
		return false, err
	}
	var missing, present []string
	for {
		entries, rerr := d.ReadDir(4096)
		for _, e := range entries {
			if e.IsDir() || e.Name() == manifestName {
				continue
			}
			key := t.key(typ, id, ts, e.Name())
			switch _, serr := c.StatObject(ctx, t.Bucket, key, minio.StatObjectOptions{}); {
			case serr == nil:
				present = append(present, key)
			case isNotFound(serr):
				missing = append(missing, e.Name())
			default:
				// Only a file the bucket says is absent is uploaded: an error that
				// is not "not found" stops the repair rather than rewriting a file
				// that may well be there.
				d.Close()
				return false, fmt.Errorf("check %s: %w", e.Name(), serr)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			d.Close()
			return false, rerr
		}
	}
	d.Close()
	if len(missing) == 0 {
		return false, nil
	}

	// A repaired file takes the snapshot's own deadline (EBS-210), read from
	// its manifest, or a new one if that lock has already run out. Before any
	// file is uploaded, the files already there and every chunk the snapshot
	// references are extended to that deadline (extending never shortens a
	// lock, and an older copy may carry earlier ones), then the manifest, last:
	// its deadline is what tells the next push the renewal is done. A renewal
	// that fails leaves the missing files for the next push to find.
	// The manifest's lock decides, whatever the target is set to now: a
	// snapshot pushed while locking was on keeps its lock even if the setting
	// has since been turned off (CodeRabbit on #151).
	manifestKey := t.key(typ, id, ts, manifestName)
	until, locked, renewManifest := time.Time{}, false, false
	_, have, rerr := c.GetObjectRetention(ctx, t.Bucket, manifestKey, "")
	switch {
	case rerr == nil && have != nil && have.After(now()):
		until, locked = *have, true
	case (rerr == nil || isNoRetention(rerr)) && t.ObjectLockDays > 0:
		// The manifest's lock has run out, or it never had one: the
		// snapshot gets a new deadline.
		until, locked, renewManifest = t.lockUntil(), true, true
	case rerr == nil || isNoRetention(rerr) || (t.ObjectLockDays == 0 && isNoLockBucket(rerr)):
		// No live lock and locking is off: plain uploads.
	default:
		// Without the manifest's deadline any choice could be shorter than
		// it; stop, and leave the missing files for the next push.
		return false, fmt.Errorf("read %s retention: %w", manifestName, rerr)
	}
	if locked {
		for _, key := range present {
			if err := extendRetention(ctx, c, t.Bucket, key, until); err != nil {
				return false, fmt.Errorf("%s: %w", path.Base(key), err)
			}
		}
		seen := map[[32]byte]struct{}{}
		if derr := bkp.StreamSnapshotDigests(snapDir, func(dig string) error {
			var k [32]byte
			if b, err := hex.DecodeString(dig); err == nil && len(b) == 32 {
				copy(k[:], b)
			}
			if _, dup := seen[k]; dup {
				return nil
			}
			seen[k] = struct{}{}
			key := t.key("chunks", dig)
			if err := extendRetention(ctx, c, t.Bucket, key, until); err != nil {
				return fmt.Errorf("%s: %w", path.Base(key), err)
			}
			return nil
		}); derr != nil {
			return false, derr
		}
		if renewManifest {
			if err := extendRetention(ctx, c, t.Bucket, manifestKey, until); err != nil {
				return false, fmt.Errorf("%s: %w", path.Base(manifestKey), err)
			}
		}
	}
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	if locked {
		opts.Mode = minio.Compliance
		opts.RetainUntilDate = until
		opts.SendContentMd5 = true
	}
	for _, name := range missing {
		key := t.key(typ, id, ts, name)
		if perr := putFileStream(ctx, c, t.Bucket, key, filepath.Join(snapDir, name), opts); perr != nil {
			return false, fmt.Errorf("upload %s: %w", name, perr)
		}
	}
	return true, nil
}

// isNoRetention reports whether a bucket said an object carries no lock.
func isNoRetention(err error) bool {
	return minio.ToErrorResponse(err).Code == "NoSuchObjectLockConfiguration"
}

// isNoLockBucket reports whether a bucket said it has no Object Lock at all.
func isNoLockBucket(err error) bool {
	switch minio.ToErrorResponse(err).Code {
	case "ObjectLockConfigurationNotFoundError", "InvalidRequest":
		return true
	}
	return false
}

// isNotFound reports whether a bucket said the object does not exist.
func isNotFound(err error) bool {
	r := minio.ToErrorResponse(err)
	return r.StatusCode == http.StatusNotFound || r.Code == "NoSuchKey" || r.Code == "NotFound"
}

// FetchChunk downloads a chunk's bytes from the bucket (for restore / integrity
// checks). Returns the raw stored bytes, bounded at maxChunkObject.
func FetchChunk(ctx context.Context, t Target, digest string) ([]byte, error) {
	c, err := newClient(t)
	if err != nil {
		return nil, err
	}
	obj, err := c.GetObject(ctx, t.Bucket, t.key("chunks", digest), minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	defer obj.Close()
	data, err := io.ReadAll(io.LimitReader(obj, maxChunkObject+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxChunkObject {
		return nil, fmt.Errorf("chunk %s exceeds %d MiB", digest, maxChunkObject>>20)
	}
	return data, nil
}
