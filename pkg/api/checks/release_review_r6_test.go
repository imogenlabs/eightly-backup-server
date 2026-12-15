package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Review-51 Major #3: provenSealedKeyUsed must always verify seal.blob against
// manifest.Files (even when manifest.Files is empty) and must reject symlinked
// or non-regular seal.blob files.
func TestSealedCheckReport_RequiresManifestEntryAndRegularSealBlob(t *testing.T) {
	makeHeader := func(t *testing.T, k chunkfmt.SealKey) []byte {
		t.Helper()
		pub, _ := k.CheckKeyPair()
		b, err := json.Marshal(chunkfmt.SealHeader{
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
		return b
	}

	writeManifest := func(t *testing.T, snapDir string, files []chunkfmt.ManifestFile) string {
		t.Helper()
		m := &chunkfmt.Manifest{
			BackupType: "host",
			BackupID:   "vault",
			BackupTime: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
			CreatedAt:  time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
			PathFormat: chunkfmt.PathFormatSealed,
			Files:      files,
		}
		if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}

	postProof := func(t *testing.T, env *checksEnv, ts, hash string, k chunkfmt.SealKey) bkp.CheckRecord {
		t.Helper()
		now := time.Now().UTC().Truncate(time.Second)
		proof := makeSealProof(k, env.store, "host", "vault", ts, hash, "all_came_back", false, 5, 5, now, "password")
		rec := env.post("/api/checks/mystore/host/vault/"+ts, map[string]any{
			"manifest_sha256": hash,
			"kind":            "recovery",
			"claimed_at":      now,
			"files_checked":   5,
			"files_total":     5,
			"outcome":         "all_came_back",
			"key_used":        "password",
			"seal_proof":      proof,
		}, env.owner, "agent-vault")
		if rec.Code != http.StatusOK {
			t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
		}
		all, err := bkp.ListAllChecks(env.dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != 1 {
			t.Fatalf("records = %d, want 1", len(all))
		}
		return all[0]
	}

	const ts = "2026-04-01T12:00:00Z"

	t.Run("empty manifest.Files refuses seal_proof", func(t *testing.T) {
		env := newChecksEnv(t)
		var k chunkfmt.SealKey
		k[0] = 0x31
		snapDir := filepath.Join(env.dir, "host", "vault", ts)
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		hdrBytes := makeHeader(t, k)
		if err := os.WriteFile(filepath.Join(snapDir, chunkfmt.SealHeaderFile), hdrBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		hash := writeManifest(t, snapDir, nil)

		got := postProof(t, env, ts, hash, k)
		if got.KeyUsed != "" {
			t.Fatalf("KeyUsed = %q, want empty when manifest.Files is empty", got.KeyUsed)
		}
	})

	t.Run("symlinked seal.blob refuses seal_proof even with matching manifest digest", func(t *testing.T) {
		env := newChecksEnv(t)
		var k chunkfmt.SealKey
		k[0] = 0x32
		snapDir := filepath.Join(env.dir, "host", "vault", ts)
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		hdrBytes := makeHeader(t, k)
		outside := filepath.Join(t.TempDir(), "outside-seal.blob")
		if err := os.WriteFile(outside, hdrBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(snapDir, chunkfmt.SealHeaderFile)); err != nil {
			t.Fatal(err)
		}
		hdrSum := sha256.Sum256(hdrBytes)
		hash := writeManifest(t, snapDir, []chunkfmt.ManifestFile{{
			Filename: chunkfmt.SealHeaderFile,
			Size:     int64(len(hdrBytes)),
			CSum:     hex.EncodeToString(hdrSum[:]),
		}})

		got := postProof(t, env, ts, hash, k)
		if got.KeyUsed != "" {
			t.Fatalf("KeyUsed = %q, want empty when seal.blob is a symlink", got.KeyUsed)
		}
	})

	t.Run("regular seal.blob listed in manifest.Files accepts valid seal_proof", func(t *testing.T) {
		env := newChecksEnv(t)
		var k chunkfmt.SealKey
		k[0] = 0x33
		snapDir := filepath.Join(env.dir, "host", "vault", ts)
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		hdrBytes := makeHeader(t, k)
		if err := os.WriteFile(filepath.Join(snapDir, chunkfmt.SealHeaderFile), hdrBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		hdrSum := sha256.Sum256(hdrBytes)
		hash := writeManifest(t, snapDir, []chunkfmt.ManifestFile{{
			Filename: chunkfmt.SealHeaderFile,
			Size:     int64(len(hdrBytes)),
			CSum:     hex.EncodeToString(hdrSum[:]),
		}})

		got := postProof(t, env, ts, hash, k)
		if got.KeyUsed != "password" {
			t.Fatalf("KeyUsed = %q, want password for regular seal.blob matching manifest.Files", got.KeyUsed)
		}
	})
}
