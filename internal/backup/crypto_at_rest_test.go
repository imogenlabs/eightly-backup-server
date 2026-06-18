package backup

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func initEncStore(t *testing.T) *ChunkStore {
	t.Helper()
	cs, err := NewEncryptedChunkStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewEncryptedChunkStore: %v", err)
	}
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return cs
}

// EBS-75 (SA-004): the default ingest path must store ciphertext, not plaintext,
// and a round-trip restore must return the original bytes.
func TestEncryptedAtRest_OnDiskBytesAreNotPlaintext(t *testing.T) {
	cs := initEncStore(t)
	if !cs.Encrypted() {
		t.Fatal("NewEncryptedChunkStore must produce an encrypted store")
	}
	// Use highly-recognizable, incompressible-ish marker so a substring search is
	// meaningful even after zstd.
	plain := []byte("VICTIM-BACKUP-PLAINTEXT-SECRET-0123456789-VICTIM-BACKUP-PLAINTEXT-SECRET")
	d := digest(plain)

	if _, err := cs.PutChunk(d, plain); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	p, err := cs.chunkPath(d)
	if err != nil {
		t.Fatalf("chunkPath: %v", err)
	}
	onDisk, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read on-disk chunk: %v", err)
	}
	if bytes.Contains(onDisk, plain) {
		t.Fatal("on-disk chunk contains the plaintext — encryption not applied (SA-004)")
	}
	if bytes.Contains(onDisk, []byte("VICTIM-BACKUP-PLAINTEXT-SECRET")) {
		t.Fatal("on-disk chunk leaks a plaintext substring (SA-004)")
	}

	// Round-trip restore.
	got, err := cs.GetChunk(d)
	if err != nil {
		t.Fatalf("GetChunk: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, plain)
	}
	if got2, err := cs.GetChunkVerified(d); err != nil || !bytes.Equal(got2, plain) {
		t.Fatalf("GetChunkVerified round-trip failed: err=%v", err)
	}
}

// A fresh unkeyed store cannot read another store's encrypted chunk: proves the
// bytes are genuinely key-protected, not merely transformed.
func TestEncryptedAtRest_UnkeyedStoreCannotRead(t *testing.T) {
	dir := t.TempDir()
	cs, err := NewEncryptedChunkStore(dir)
	if err != nil {
		t.Fatalf("NewEncryptedChunkStore: %v", err)
	}
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	plain := []byte("top secret backup block")
	d := digest(plain)
	if _, err := cs.PutChunk(d, plain); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	// Plaintext-at-rest store over the same directory: it would zstd-decompress
	// the ciphertext, which must fail (it is not valid zstd).
	plainStore := NewChunkStore(dir)
	if _, err := plainStore.GetChunk(d); err == nil {
		t.Fatal("an unkeyed store must not be able to decompress an encrypted chunk")
	}
}

// EBS-76 (SA-005): a write whose content does not hash to the claimed digest is
// rejected on the client-reachable upload paths, and nothing is stored.
func TestDigestMismatchRejected_PlainAndCompressed(t *testing.T) {
	cs := initEncStore(t)

	realData := []byte("the genuine block")
	wrongDigest := digest([]byte("a different block entirely"))

	// plain mode: PutChunk verifies SHA256(plaintext)==digest.
	if _, err := cs.PutChunk(wrongDigest, realData); err == nil {
		t.Fatal("PutChunk accepted content that does not match the claimed digest")
	} else if !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest mismatch, got: %v", err)
	}
	if cs.HasChunk(wrongDigest) {
		t.Fatal("poisoned digest was stored despite verification failure")
	}

	// compressed mode: PutChunkVerified decompresses then verifies the plaintext.
	compressed, err := chunkfmt.CompressChunk(realData)
	if err != nil {
		t.Fatalf("compress: %v", err)
	}
	if _, err := cs.PutChunkVerified(wrongDigest, compressed); err == nil {
		t.Fatal("PutChunkVerified accepted compressed content under a wrong digest")
	}
	if cs.HasChunk(wrongDigest) {
		t.Fatal("poisoned digest was stored via the compressed path")
	}

	// A correct digest still works (no false rejection).
	good := digest(realData)
	if _, err := cs.PutChunk(good, realData); err != nil {
		t.Fatalf("PutChunk rejected matching content: %v", err)
	}
	if !cs.HasChunk(good) {
		t.Fatal("matching chunk was not stored")
	}
}

// verifyStored is the SA-005 guard used by client-reachable paths; confirm it
// rejects bytes that do not reconstruct to the claimed digest.
func TestVerifyStored_RejectsJunk(t *testing.T) {
	cs := initEncStore(t)
	plain := []byte("real")
	d := digest(plain)
	sealed, err := cs.sealForDisk(plain)
	if err != nil {
		t.Fatalf("sealForDisk: %v", err)
	}
	if err := cs.verifyStored(d, sealed); err != nil {
		t.Fatalf("verifyStored rejected valid sealed bytes: %v", err)
	}
	if err := cs.verifyStored(digest([]byte("other")), sealed); err == nil {
		t.Fatal("verifyStored accepted sealed bytes under a mismatched digest")
	}
	if err := cs.verifyStored(d, []byte("not even decryptable")); err == nil {
		t.Fatal("verifyStored accepted undecryptable junk")
	}
}
