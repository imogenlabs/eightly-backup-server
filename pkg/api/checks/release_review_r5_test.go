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

// Finding #4: provenSealedKeyUsed must verify seal.blob against m.Files's
// recorded SHA-256 and size, so a swapped seal.blob on disk is refused.
func TestSealedCheckReport_TamperedSealBlobRejectedAgainstManifest(t *testing.T) {
	env := newChecksEnv(t)
	var realKey, evilKey chunkfmt.SealKey
	realKey[0] = 0x11
	evilKey[0] = 0x22
	const ts = "2026-04-01T12:00:00Z"

	snapDir := filepath.Join(env.dir, "host", "vault", ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makeHeader := func(k chunkfmt.SealKey) []byte {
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

	realHdr := makeHeader(realKey)
	if err := os.WriteFile(filepath.Join(snapDir, chunkfmt.SealHeaderFile), realHdr, 0o600); err != nil {
		t.Fatal(err)
	}
	hdrSum := sha256.Sum256(realHdr)
	m := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "vault",
		BackupTime: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		PathFormat: chunkfmt.PathFormatSealed,
		Files: []chunkfmt.ManifestFile{
			{
				Filename: chunkfmt.SealHeaderFile,
				Size:     int64(len(realHdr)),
				CSum:     hex.EncodeToString(hdrSum[:]),
			},
		},
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	rawManifest, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	mSum := sha256.Sum256(rawManifest)
	hash := hex.EncodeToString(mSum[:])

	// Tamper with seal.blob on disk after index.json recorded its digest.
	if err := os.WriteFile(filepath.Join(snapDir, chunkfmt.SealHeaderFile), makeHeader(evilKey), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	proof := makeSealProof(evilKey, env.store, "host", "vault", ts, hash, "all_came_back", false, 5, 5, now, "password")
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
	if all[0].KeyUsed != "" {
		t.Fatalf("KeyUsed = %q, want empty when seal.blob does not match manifest CSum", all[0].KeyUsed)
	}
}

// Finding #13 (summary part): sealedCheckSummary must honor req.Sample even
// when files_checked == files_total.
func TestSealedCheckReport_SampleFlagReflectedInSummaryWhenAllChecked(t *testing.T) {
	env := newChecksEnv(t)
	var k chunkfmt.SealKey
	k[0] = 29
	const ts = "2026-04-01T12:00:00Z"
	hash := env.makeSealedSnapshot("host", "vault", ts, k)
	now := time.Now().UTC().Truncate(time.Second)

	proof := makeSealProof(k, env.store, "host", "vault", ts, hash, "all_came_back", true, 10, 10, now, "password")
	rec := env.post("/api/checks/mystore/host/vault/"+ts, map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"claimed_at":      now,
		"files_checked":   10,
		"files_total":     10,
		"sample":          true,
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
	got := all[0]
	want := "10 of 10 file(s) restored and matched (sample)"
	if got.Summary != want {
		t.Fatalf("Summary = %q, want %q", got.Summary, want)
	}
}
