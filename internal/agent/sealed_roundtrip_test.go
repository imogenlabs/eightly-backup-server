package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// TestSealedBackupThenRestoreRoundTrip runs the real sealed backup into a fake
// server, then serves exactly what that server stored to the real sealed
// restore, with the password and again with the recovery key. Every file must
// come back byte for byte, including one large enough to span several pieces
// and small files that share a piece.
func TestSealedBackupThenRestoreRoundTrip(t *testing.T) {
	const password = "round-trip-sealing-passphrase"
	cfgFile, pwFile, rkFile := setupSealForTest(t, password)
	srv, bcfg := newFakeSealedServer(t)
	bcfg.SealConfigFile = cfgFile
	bcfg.SealPasswordFile = pwFile

	src := filepath.Join(t.TempDir(), "data")
	big := make([]byte, 5<<20+12345) // spans several pieces
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{
		"big.bin":           big,
		"notes/a.txt":       []byte("first small file"),
		"notes/b.txt":       []byte("second small file, a little longer"),
		"notes/deep/c.txt":  []byte("third"),
		"notes/deep/empty":  {},
		"photos/readme.txt": bytes.Repeat([]byte("same line\n"), 500),
	}
	for rel, body := range want {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("notes/a.txt", filepath.Join(src, "link-to-a")); err != nil {
			t.Fatal(err)
		}
	}

	bcfg.Paths = []string{src}
	if _, err := Backup(bcfg, nil); err != nil {
		t.Fatalf("sealed backup: %v", err)
	}
	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("sealed session not finished as format 4: %+v", sess)
	}

	bt, err := time.Parse(time.RFC3339, sess.BackupTime)
	if err != nil {
		t.Fatalf("backup time %q: %v", sess.BackupTime, err)
	}
	manifest := &chunkfmt.Manifest{BackupType: "host", BackupID: sess.BackupID, BackupTime: bt, PathFormat: chunkfmt.PathFormatSealedStream}
	for name, data := range sess.Files {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		})
	}
	fx := &sealedFixture{
		datastore:  bcfg.Datastore,
		backupType: "host",
		backupID:   sess.BackupID,
		backupTime: sess.BackupTime,
		manifest:   manifest,
		files:      sess.Files,
		chunks:     srv.chunks,
		pieceHits:  map[string]int{},
	}

	restoreAndCompare := func(t *testing.T, keyCfg func(*Config)) {
		rcfg, _ := fx.serve(t)
		keyCfg(&rcfg)
		dest := filepath.Join(t.TempDir(), "restored")
		if _, err := RestoreWithOptions(rcfg, RestoreOptions{Dest: dest}, nil); err != nil {
			t.Fatalf("sealed restore: %v", err)
		}
		for rel, body := range want {
			got, err := os.ReadFile(filepath.Join(dest, "data", filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("read restored %s: %v", rel, err)
			}
			if !bytes.Equal(got, body) {
				t.Fatalf("%s came back different: %d bytes, want %d", rel, len(got), len(body))
			}
		}
		if runtime.GOOS != "windows" {
			target, err := os.Readlink(filepath.Join(dest, "data", "link-to-a"))
			if err != nil || target != "notes/a.txt" {
				t.Fatalf("link-to-a = %q, %v; want notes/a.txt", target, err)
			}
			fi, err := os.Stat(filepath.Join(dest, "data", "notes", "a.txt"))
			if err != nil || fi.Mode().Perm() != 0o640 {
				t.Fatalf("notes/a.txt mode = %v, %v; want 0640", fi.Mode().Perm(), err)
			}
		}
	}

	t.Run("password", func(t *testing.T) {
		t.Setenv(sealPasswordEnv, "")
		restoreAndCompare(t, func(c *Config) { c.SealPasswordFile = pwFile })
	})
	t.Run("recovery key", func(t *testing.T) {
		t.Setenv(sealPasswordEnv, "")
		restoreAndCompare(t, func(c *Config) { c.SealRecoveryKeyFile = rkFile })
	})
}
