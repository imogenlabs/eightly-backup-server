package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A verify on a new, empty datastore must not create a key: a restore from the
// cloud has to be able to give it the owner's key afterwards (EBS-212).
func TestVerifyDoesNotCreateAKey(t *testing.T) {
	dir := t.TempDir()
	if err := NewChunkStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := RunVerify(dir); err != nil {
		t.Fatalf("verify on an empty datastore: %v", err)
	}
	if chunkfmt.MasterKeyExists(dir) {
		t.Fatal("verify created a datastore key")
	}
}

// With no key on disk, a signed snapshot does not verify against anything
// predictable (CodeRabbit on #153).
func TestVerifyWithoutAKeyRefusesSignedSnapshots(t *testing.T) {
	dir := t.TempDir()
	if err := NewChunkStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "host", "h1", "2026-12-01T00:00:00Z")
	if err := os.MkdirAll(snap, 0o700); err != nil {
		t.Fatal(err)
	}
	var zero chunkfmt.MasterKey
	m := &chunkfmt.Manifest{BackupType: "host", BackupID: "h1", BackupTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	if err := chunkfmt.SignManifestStruct(m, zero.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snap, m); err != nil {
		t.Fatal(err)
	}
	res, err := RunVerify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) == 0 {
		t.Fatalf("a manifest signed with an all-zero key verified on a keyless datastore: %+v", res)
	}
}
