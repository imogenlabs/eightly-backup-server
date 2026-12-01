// Package cloud pushes an encrypted, deduplicated, optionally Object-Lock-
// immutable copy of a datastore to an S3-compatible bucket (AWS/B2/R2/Wasabi).
// Chunk bytes are uploaded verbatim (already compressed/encrypted on disk), so
// client-side encryption is preserved end to end.
package cloud

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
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
	SnapshotsPushed  int      `json:"snapshots_pushed"`
	SnapshotsSkipped int      `json:"snapshots_skipped"`
	ChunksPushed     int      `json:"chunks_pushed"`
	ChunksSkipped    int      `json:"chunks_skipped"`
	BytesPushed      int64    `json:"bytes_pushed"`
	Errors           []string `json:"errors"`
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
			result.SnapshotsSkipped++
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

// bucket is the slice of *minio.Client that pushSnapshot needs; tests use a fake.
type bucket interface {
	StatObject(ctx context.Context, bucketName, objectName string, opts minio.StatObjectOptions) (minio.ObjectInfo, error)
	PutObject(ctx context.Context, bucketName, objectName string, reader io.Reader, objectSize int64, opts minio.PutObjectOptions) (minio.UploadInfo, error)
	GetObjectRetention(ctx context.Context, bucketName, objectName, versionID string) (*minio.RetentionMode, *time.Time, error)
	PutObjectRetention(ctx context.Context, bucketName, objectName string, opts minio.PutObjectRetentionOptions) error
}

func pushSnapshot(ctx context.Context, c bucket, cs *bkp.ChunkStore, t Target, snapDir, typ, id, ts string, result *PushResult) error {
	// Chunks first, so the manifest (its presence marks the snapshot complete)
	// is only written after all its data is durably uploaded.
	digests, err := bkp.SnapshotDigests(snapDir)
	if err != nil {
		return err
	}
	// One deadline for the whole snapshot: reused chunks, new chunks, index
	// files and the manifest all stay locked until the same moment (EBS-210).
	lockUntil := t.lockUntil()
	for _, dig := range digests {
		chunkKey := t.key("chunks", dig)
		if _, serr := c.StatObject(ctx, t.Bucket, chunkKey, minio.StatObjectOptions{}); serr == nil {
			if t.ObjectLockDays > 0 {
				if err := extendRetention(ctx, c, t.Bucket, chunkKey, lockUntil); err != nil {
					return fmt.Errorf("chunk %s: %w", dig[:12], err)
				}
			}
			result.ChunksSkipped++
			continue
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
	}

	// index.json in the bucket is what marks a snapshot complete, so it goes up
	// last, after every other file has been confirmed. Directory order would put
	// it ahead of root.files.didx and friends.
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return err
	}
	var names []string
	hasManifest := false
	for _, e := range entries {
		switch {
		case e.IsDir():
		case e.Name() == manifestName:
			hasManifest = true
		default:
			names = append(names, e.Name())
		}
	}
	if hasManifest {
		names = append(names, manifestName)
	}
	for _, name := range names {
		data, rerr := os.ReadFile(filepath.Join(snapDir, name))
		if rerr != nil {
			return rerr
		}
		key := t.key(typ, id, ts, name)
		if _, perr := c.PutObject(ctx, t.Bucket, key, bytes.NewReader(data), int64(len(data)), t.putOpts("application/octet-stream", lockUntil)); perr != nil {
			return fmt.Errorf("upload %s: %w", name, perr)
		}
	}
	return nil
}

// FetchChunk downloads a chunk's bytes from the bucket (for restore / integrity
// checks). Returns the raw stored bytes.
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
	return io.ReadAll(obj)
}
