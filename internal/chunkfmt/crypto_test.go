package chunkfmt

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestDeriveKeyDeterministic(t *testing.T) {
	salt := [32]byte{1, 2, 3, 4, 5}
	k1 := DeriveKey("hunter2", salt[:])
	k2 := DeriveKey("hunter2", salt[:])
	if k1 != k2 {
		t.Fatal("same password+salt must produce same key")
	}
}

func TestDeriveKeyDifferentPasswords(t *testing.T) {
	salt := [32]byte{1, 2, 3}
	k1 := DeriveKey("password1", salt[:])
	k2 := DeriveKey("password2", salt[:])
	if k1 == k2 {
		t.Fatal("different passwords must produce different keys")
	}
}

func TestDeriveKeyDifferentSalts(t *testing.T) {
	s1 := [32]byte{1}
	s2 := [32]byte{2}
	k1 := DeriveKey("same", s1[:])
	k2 := DeriveKey("same", s2[:])
	if k1 == k2 {
		t.Fatal("different salts must produce different keys")
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := DeriveKey("test-password", []byte("salt"))
	plaintext := []byte("the quick brown fox jumps over the lazy dog")

	encrypted, err := EncryptChunk(key, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	if bytes.Equal(encrypted, plaintext) {
		t.Fatal("encrypted data should differ from plaintext")
	}

	decrypted, err := DecryptChunk(key, encrypted)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("round-trip mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptDecryptLargeData(t *testing.T) {
	key := DeriveKey("large-test", []byte("salt"))
	plaintext := make([]byte, 4*1024*1024) // 4MB
	rand.Read(plaintext)

	encrypted, err := EncryptChunk(key, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	decrypted, err := DecryptChunk(key, encrypted)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatal("large data round-trip mismatch")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	key1 := DeriveKey("correct-password", []byte("salt"))
	key2 := DeriveKey("wrong-password", []byte("salt"))

	encrypted, err := EncryptChunk(key1, []byte("secret data"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	_, err = DecryptChunk(key2, encrypted)
	if err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	key := DeriveKey("tamper-test", []byte("salt"))
	encrypted, err := EncryptChunk(key, []byte("original data"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	// Flip a byte in the middle of the ciphertext (past the nonce)
	tampered := make([]byte, len(encrypted))
	copy(tampered, encrypted)
	tampered[len(tampered)/2] ^= 0xff

	_, err = DecryptChunk(key, tampered)
	if err == nil {
		t.Fatal("decrypt of tampered ciphertext should fail")
	}
}

func TestDecryptTooShort(t *testing.T) {
	key := DeriveKey("short", []byte("salt"))
	_, err := DecryptChunk(key, []byte("tiny"))
	if err == nil {
		t.Fatal("decrypt of too-short input should fail")
	}
}

func TestEncryptEmptyData(t *testing.T) {
	key := DeriveKey("empty", []byte("salt"))
	encrypted, err := EncryptChunk(key, []byte{})
	if err != nil {
		t.Fatalf("encrypt empty: %v", err)
	}

	decrypted, err := DecryptChunk(key, encrypted)
	if err != nil {
		t.Fatalf("decrypt empty: %v", err)
	}

	if len(decrypted) != 0 {
		t.Fatalf("expected empty, got %d bytes", len(decrypted))
	}
}

func TestSignVerifyManifestRoundTrip(t *testing.T) {
	key := DeriveKey("manifest-key", []byte("salt"))
	manifest := []byte(`{"backup_type":"vm","backup_id":"test-vm"}`)

	sig := SignManifest(key, manifest)
	if sig == "" {
		t.Fatal("signature should not be empty")
	}

	if !VerifyManifest(key, manifest, sig) {
		t.Fatal("valid signature should verify")
	}
}

func TestVerifyManifestTamperedData(t *testing.T) {
	key := DeriveKey("manifest-key", []byte("salt"))
	manifest := []byte(`{"backup_type":"vm","backup_id":"test-vm"}`)
	sig := SignManifest(key, manifest)

	tampered := []byte(`{"backup_type":"vm","backup_id":"evil-vm"}`)
	if VerifyManifest(key, tampered, sig) {
		t.Fatal("tampered manifest should not verify")
	}
}

func TestVerifyManifestWrongKey(t *testing.T) {
	key1 := DeriveKey("key-one", []byte("salt"))
	key2 := DeriveKey("key-two", []byte("salt"))
	manifest := []byte(`{"data":"test"}`)

	sig := SignManifest(key1, manifest)
	if VerifyManifest(key2, manifest, sig) {
		t.Fatal("wrong key should not verify")
	}
}

func TestKeyFingerprintDeterministic(t *testing.T) {
	key := DeriveKey("fingerprint-test", []byte("salt"))
	fp1 := KeyFingerprint(key)
	fp2 := KeyFingerprint(key)
	if fp1 != fp2 {
		t.Fatal("fingerprint should be deterministic")
	}
	if len(fp1) != 64 {
		t.Fatalf("fingerprint should be 64 hex chars, got %d", len(fp1))
	}
}

func TestKeyFingerprintDifferentKeys(t *testing.T) {
	k1 := DeriveKey("key-a", []byte("salt"))
	k2 := DeriveKey("key-b", []byte("salt"))
	if KeyFingerprint(k1) == KeyFingerprint(k2) {
		t.Fatal("different keys should have different fingerprints")
	}
}

func TestGenerateSalt(t *testing.T) {
	s1, err := GenerateSalt()
	if err != nil {
		t.Fatalf("generate salt: %v", err)
	}
	s2, err := GenerateSalt()
	if err != nil {
		t.Fatalf("generate salt: %v", err)
	}
	if s1 == s2 {
		t.Fatal("two generated salts should not be equal")
	}
}

// TestDeriveKeyIterationCount gates the PBKDF2 work factor against the OWASP
// Password Storage Cheat Sheet floor for PBKDF2-HMAC-SHA256 (>= 600,000). If a
// future edit lowers pbkdf2Iterations below the floor, this test fails the build
// rather than silently weakening passphrase-derived keys (EBS-118 / SA-021).
func TestDeriveKeyIterationCount(t *testing.T) {
	const owaspFloor = 600_000
	if pbkdf2Iterations < owaspFloor {
		t.Fatalf("pbkdf2Iterations = %d, must be >= %d (OWASP PBKDF2-HMAC-SHA256 floor)", pbkdf2Iterations, owaspFloor)
	}
}
