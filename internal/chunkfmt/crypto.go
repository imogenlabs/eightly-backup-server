package chunkfmt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"golang.org/x/crypto/pbkdf2"
)

// pbkdf2Iterations follows the OWASP Password Storage Cheat Sheet recommendation
// for PBKDF2-HMAC-SHA256 (>= 600,000 iterations). The live chunk-store path derives
// keys via HKDF from a random master key (see key.go), so this passphrase-based
// derivation is only reached through the exported DeriveKey helper / legacy callers —
// but it must still meet current guidance whenever it is used. (SA-021 / EBS-92)
const pbkdf2Iterations = 600_000

// DeriveKey derives a 256-bit encryption key from a password using PBKDF2-HMAC-SHA256.
func DeriveKey(password string, salt []byte) [32]byte {
	dk := pbkdf2.Key([]byte(password), salt, pbkdf2Iterations, 32, sha256.New)
	var key [32]byte
	copy(key[:], dk)
	return key
}

// GenerateSalt returns 32 random bytes for key derivation.
func GenerateSalt() ([32]byte, error) {
	var salt [32]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return salt, fmt.Errorf("generate salt: %w", err)
	}
	return salt, nil
}

// EncryptChunk encrypts data with AES-256-GCM.
// Returns: nonce (12 bytes) || ciphertext || auth tag (16 bytes).
func EncryptChunk(key [32]byte, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}

	// Seal appends ciphertext+tag after nonce
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// DecryptChunk decrypts AES-256-GCM encrypted data.
// Input format: nonce (12 bytes) || ciphertext || auth tag (16 bytes).
func DecryptChunk(key [32]byte, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize+gcm.Overhead() {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce := ciphertext[:nonceSize]
	sealed := ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, sealed, nil)
}

// SignManifest computes HMAC-SHA256 of the manifest JSON using the encryption key.
func SignManifest(key [32]byte, manifestJSON []byte) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(manifestJSON)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyManifest checks the HMAC-SHA256 signature of a manifest.
func VerifyManifest(key [32]byte, manifestJSON []byte, signature string) bool {
	expected := SignManifest(key, manifestJSON)
	return hmac.Equal([]byte(expected), []byte(signature))
}

// KeyFingerprint returns the SHA256 hex fingerprint of an encryption key.
func KeyFingerprint(key [32]byte) string {
	h := sha256.Sum256(key[:])
	return hex.EncodeToString(h[:])
}
