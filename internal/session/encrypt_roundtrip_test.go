package session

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

// End-to-end: ingest a chunk the way the server does (encrypted store), Finish
// the session (which signs the manifest), then prove (1) the on-disk chunk is
// ciphertext not plaintext (SA-004), (2) it decrypts back to the original
// (round-trip restore), and (3) the manifest is signed and verifies, while a
// tampered manifest is rejected (SA-006/SA-077).
func TestIngestFinish_EncryptsAndSigns(t *testing.T) {
	sm, dir := testSessionManager(t)
	bt := time.Date(2026, 6, 17, 12, 0, 0, 0, time.UTC)

	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Ingest a chunk through the encrypted store (the real handler path).
	cs, err := bkp.NewEncryptedChunkStore(dir)
	if err != nil {
		t.Fatalf("NewEncryptedChunkStore: %v", err)
	}
	plain := []byte("PLAINTEXT-MARKER-secret-backup-block-PLAINTEXT-MARKER")
	h := sha256.Sum256(plain)
	d := hex.EncodeToString(h[:])
	if _, err := cs.PutChunk(d, plain); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}
	s.IncrChunks()
	// A snapshot file so the manifest has content.
	if err := os.WriteFile(filepath.Join(s.SnapDir, "disk0.fidx"), []byte("idx"), 0644); err != nil {
		t.Fatalf("write fidx: %v", err)
	}

	m, err := sm.Finish(s.ID)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	// SA-004: manifest marked encrypted, on-disk chunk is not plaintext.
	if !m.Encrypted {
		t.Fatal("manifest should be marked Encrypted")
	}
	chunkFile := filepath.Join(dir, ".chunks", d[:4], d)
	onDisk, err := os.ReadFile(chunkFile)
	if err != nil {
		t.Fatalf("read on-disk chunk: %v", err)
	}
	if bytes.Contains(onDisk, []byte("PLAINTEXT-MARKER")) {
		t.Fatal("on-disk chunk leaks plaintext (SA-004)")
	}

	// Round-trip restore via the keyed store.
	got, err := cs.GetChunkVerified(d)
	if err != nil {
		t.Fatalf("GetChunkVerified: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("round-trip restore mismatch")
	}

	// SA-006/SA-077: manifest is signed and verifies with the HMAC subkey.
	if m.Signature == "" {
		t.Fatal("manifest is not signed")
	}
	mk, err := chunkfmt.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	if err := chunkfmt.VerifyManifestSignature(m, mk.HMACKey()); err != nil {
		t.Fatalf("valid manifest failed verification: %v", err)
	}
	// Reusing the encryption key as the MAC key must NOT verify (key separation).
	if err := chunkfmt.VerifyManifestSignature(m, mk.EncryptionKey()); err == nil {
		t.Fatal("manifest verified under encryption key — keys not separated (SA-006)")
	}

	// Tamper the persisted manifest and confirm a fresh read rejects it.
	persisted, err := chunkfmt.ReadManifest(s.SnapDir)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	persisted.Files = append(persisted.Files, chunkfmt.ManifestFile{Filename: "evil", Size: 1, CSum: "x"})
	if err := chunkfmt.VerifyManifestSignature(persisted, mk.HMACKey()); err == nil {
		t.Fatal("tampered manifest passed verification (SA-006)")
	}
}
