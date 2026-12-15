package syncengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
)

type spyPusher struct {
	created []int
}

func (s *spyPusher) ListSnapshots(datastore, backupType, backupID string) ([]string, error) {
	return nil, nil
}
func (s *spyPusher) CreateSession(datastore, backupType, backupID, backupTime string, pathFormat int) (string, error) {
	s.created = append(s.created, pathFormat)
	return "sess-1", nil
}
func (s *spyPusher) CheckChunks(sessionID string, digests []string) ([]string, error) {
	return nil, nil
}
func (s *spyPusher) UploadChunk(sessionID, digest string, data []byte) error      { return nil }
func (s *spyPusher) UploadFile(sessionID, action, name string, data []byte) error { return nil }
func (s *spyPusher) FinishSession(sessionID string) error                         { return nil }
func (s *spyPusher) CancelSession(sessionID string) error                         { return nil }

// Finding #10 (push): RunPush must skip in-flight snapshot directories that do
// not yet have index.json, and pushSnapshot must fail if index.json cannot be read.
func TestRunPush_SkipsInFlightDirectoryWithoutManifest(t *testing.T) {
	local := t.TempDir()
	cs, err := bkp.NewEncryptedChunkStore(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}

	// Create one finished sealed snapshot so ds.ListContent lists the group,
	// plus a second in-flight sealed upload directory without index.json.
	buildLocalSealedSnapshot(t, local, "vault", "2026-06-01T10:00:00Z")
	inFlight := filepath.Join(local, "host", "vault", "2026-06-02T10:00:00Z")
	if err := os.MkdirAll(inFlight, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inFlight, session.SealedHeaderFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	pusher := &spyPusher{}
	res, err := RunPush(local, pusher, "remote", nil)
	if err != nil {
		t.Fatalf("RunPush: %v", err)
	}
	if res.SnapshotsPushed != 1 {
		t.Fatalf("SnapshotsPushed = %d, want 1 (in-flight dir must be skipped); created=%v errors=%v",
			res.SnapshotsPushed, pusher.created, res.Errors)
	}
	for _, pf := range pusher.created {
		if pf != session.PathFormatSealed {
			t.Fatalf("CreateSession called with path_format=%d, want only %d", pf, session.PathFormatSealed)
		}
	}
}

func TestPushSnapshot_FailsWhenManifestMissingOrCorrupt(t *testing.T) {
	local := t.TempDir()
	cs, err := bkp.NewEncryptedChunkStore(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}

	corruptDir := filepath.Join(local, "host", "vault", "2026-06-02T10:00:00Z")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, "index.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	pusher := &spyPusher{}
	if err := pushSnapshot(local, cs, pusher, "remote", "host", "vault", "2026-06-02T10:00:00Z", &SyncResult{}); err == nil {
		t.Fatal("pushSnapshot succeeded with corrupt index.json, want error")
	}
	if len(pusher.created) != 0 {
		t.Fatalf("CreateSession was called %d times on corrupt manifest, want 0", len(pusher.created))
	}
}

type badSealedPuller struct {
	manifest *chunkfmt.Manifest
	files    map[string][]byte
}

func (p *badSealedPuller) ListGroups(datastore string) ([]Group, error) {
	return []Group{{BackupType: "host", BackupID: "vault"}}, nil
}
func (p *badSealedPuller) ListSnapshots(datastore, backupType, backupID string) ([]string, error) {
	return []string{"2026-06-01T10:00:00Z"}, nil
}
func (p *badSealedPuller) GetManifest(datastore, backupType, backupID, backupTime string) (*chunkfmt.Manifest, error) {
	return p.manifest, nil
}
func (p *badSealedPuller) GetFile(datastore, backupType, backupID, backupTime, filename string) ([]byte, error) {
	return p.files[filename], nil
}
func (p *badSealedPuller) GetChunk(datastore, digest string) ([]byte, error) {
	return nil, os.ErrNotExist
}

// Finding #10 (pull): RunSync must validate the sealed layout before signing
// and publishing a pulled path_format=3 snapshot.
func TestPullSnapshot_RejectsIncompleteSealedSnapshot(t *testing.T) {
	local := t.TempDir()
	cs, err := bkp.NewEncryptedChunkStore(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}

	var sk chunkfmt.SealKey
	sk[0] = 9
	pub, _ := sk.CheckKeyPair()
	hdrBytes, err := json.Marshal(chunkfmt.SealHeader{
		Format:         "ebs-sealed-v1",
		KDF:            "pbkdf2-sha256",
		Iterations:     600_000,
		Salt:           bytes.Repeat([]byte{0x11}, 32),
		ArchiveSalt:    bytes.Repeat([]byte{0x22}, 32),
		CheckPublicKey: pub,
		ArchiveParts:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, nil); err != nil {
		t.Fatal(err)
	}
	hdrSum := sha256.Sum256(hdrBytes)
	didxSum := sha256.Sum256(didxBuf.Bytes())

	// Missing seal-archive-0001.blob even though seal.blob declares archive_parts=1.
	puller := &badSealedPuller{
		manifest: &chunkfmt.Manifest{
			BackupType: "host",
			BackupID:   "vault",
			BackupTime: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
			PathFormat: session.PathFormatSealed,
			Files: []chunkfmt.ManifestFile{
				{Filename: session.SealedHeaderFile, Size: int64(len(hdrBytes)), CSum: hex.EncodeToString(hdrSum[:])},
				{Filename: session.SealedIndexFile, Size: int64(didxBuf.Len()), CSum: hex.EncodeToString(didxSum[:])},
			},
		},
		files: map[string][]byte{
			session.SealedHeaderFile: hdrBytes,
			session.SealedIndexFile:  didxBuf.Bytes(),
		},
	}

	res, err := RunSync(local, puller, "remote", nil)
	if err != nil {
		t.Fatalf("RunSync: %v", err)
	}
	if res.SnapshotsPulled != 0 || len(res.Errors) == 0 {
		t.Fatalf("incomplete sealed snapshot was accepted: pulled=%d errors=%v", res.SnapshotsPulled, res.Errors)
	}
	if _, statErr := os.Stat(filepath.Join(local, "host", "vault", "2026-06-01T10:00:00Z", "index.json")); !os.IsNotExist(statErr) {
		t.Fatal("incomplete sealed snapshot manifest was published locally")
	}
}
