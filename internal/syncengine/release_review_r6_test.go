package syncengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Review-51 Major #4: pullSnapshot must validate manifest.PathFormat against
// the allowed values (0, PathFormatEscaped, PathFormatSealed) and reject sealed
// layout filenames (and index.json) inside unsealed snapshots.
func TestPullSnapshot_RejectsSealedFilenamesInUnsealedAndBadPathFormat(t *testing.T) {
	var emptyDidx bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&emptyDidx, nil); err != nil {
		t.Fatal(err)
	}
	didxBytes := emptyDidx.Bytes()
	didxSum := sha256.Sum256(didxBytes)
	didxHex := hex.EncodeToString(didxSum[:])

	blobBytes := []byte(`{"format":"ebs-sealed-v1"}`)
	blobSum := sha256.Sum256(blobBytes)
	blobHex := hex.EncodeToString(blobSum[:])

	cases := []struct {
		name       string
		pathFormat int
		files      map[string][]byte
		manifestFs []chunkfmt.ManifestFile
		wantAccept bool
	}{
		{
			name:       "unsealed escaped with seal.blob rejected",
			pathFormat: chunkfmt.PathFormatEscaped,
			files: map[string][]byte{
				"docs__a.txt.didx":      didxBytes,
				chunkfmt.SealHeaderFile: blobBytes,
			},
			manifestFs: []chunkfmt.ManifestFile{
				{Filename: "docs__a.txt.didx", Size: int64(len(didxBytes)), CSum: didxHex},
				{Filename: chunkfmt.SealHeaderFile, Size: int64(len(blobBytes)), CSum: blobHex},
			},
		},
		{
			name:       "unsealed legacy with seal-archive-0001.blob rejected",
			pathFormat: 0,
			files: map[string][]byte{
				"docs__a.txt.didx":       didxBytes,
				"seal-archive-0001.blob": blobBytes,
			},
			manifestFs: []chunkfmt.ManifestFile{
				{Filename: "docs__a.txt.didx", Size: int64(len(didxBytes)), CSum: didxHex},
				{Filename: "seal-archive-0001.blob", Size: int64(len(blobBytes)), CSum: blobHex},
			},
		},
		{
			name:       "unsealed escaped with sealed pieces index rejected",
			pathFormat: chunkfmt.PathFormatEscaped,
			files: map[string][]byte{
				chunkfmt.SealIndexFile: didxBytes,
			},
			manifestFs: []chunkfmt.ManifestFile{
				{Filename: chunkfmt.SealIndexFile, Size: int64(len(didxBytes)), CSum: didxHex},
			},
		},
		{
			name:       "unsealed escaped with index.json entry rejected",
			pathFormat: chunkfmt.PathFormatEscaped,
			files: map[string][]byte{
				"index.json": blobBytes,
			},
			manifestFs: []chunkfmt.ManifestFile{
				{Filename: "index.json", Size: int64(len(blobBytes)), CSum: blobHex},
			},
		},
		{
			name:       "unsupported path_format 1 rejected",
			pathFormat: 1,
			files: map[string][]byte{
				"docs__a.txt.didx": didxBytes,
			},
			manifestFs: []chunkfmt.ManifestFile{
				{Filename: "docs__a.txt.didx", Size: int64(len(didxBytes)), CSum: didxHex},
			},
		},
		{
			name:       "valid unsealed escaped snapshot accepted",
			pathFormat: chunkfmt.PathFormatEscaped,
			files: map[string][]byte{
				"docs__a.txt.didx": didxBytes,
			},
			manifestFs: []chunkfmt.ManifestFile{
				{Filename: "docs__a.txt.didx", Size: int64(len(didxBytes)), CSum: didxHex},
			},
			wantAccept: true,
		},
	}

	const ts = "2026-06-01T10:00:00Z"
	bt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local := t.TempDir()
			cs, err := bkp.NewEncryptedChunkStore(local)
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.Init(); err != nil {
				t.Fatal(err)
			}

			puller := &badSealedPuller{
				manifest: &chunkfmt.Manifest{
					BackupType: "host",
					BackupID:   "vault",
					BackupTime: bt,
					CreatedAt:  bt,
					PathFormat: tc.pathFormat,
					Files:      tc.manifestFs,
				},
				files: tc.files,
			}

			res, err := RunSync(local, puller, "remote", nil)
			if err != nil {
				t.Fatalf("RunSync fatal error: %v", err)
			}
			snapDir := filepath.Join(local, "host", "vault", ts)
			_, statErr := os.Stat(snapDir)

			if tc.wantAccept {
				if res.SnapshotsPulled != 1 || len(res.Errors) != 0 {
					t.Fatalf("expected valid snapshot to sync: pulled=%d errors=%v", res.SnapshotsPulled, res.Errors)
				}
				if statErr != nil {
					t.Fatalf("expected snapshot dir to exist: %v", statErr)
				}
				return
			}

			if res.SnapshotsPulled != 0 || len(res.Errors) == 0 {
				t.Fatalf("expected invalid snapshot to be rejected: pulled=%d errors=%v", res.SnapshotsPulled, res.Errors)
			}
			if !os.IsNotExist(statErr) {
				t.Fatalf("rejected snapshot was published at %s", snapDir)
			}
		})
	}
}
