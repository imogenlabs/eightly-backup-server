package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"time"
)

// TokenPrefix marks an EBS API token so it's recognizable in logs and headers.
const TokenPrefix = "ebs_"

// GenerateAPIToken returns a new plaintext token and the hash to persist. The
// plaintext is shown to the caller once and never stored.
func GenerateAPIToken() (plaintext, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	plaintext = TokenPrefix + hex.EncodeToString(b)
	return plaintext, HashToken(plaintext), nil
}

// HashToken returns the storage hash of a plaintext token.
func HashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// VerifyAPIToken resolves a plaintext bearer token to its owning user ID.
// Returns ok=false for malformed, unknown, disabled, or expired tokens.
func (m *Manager) VerifyAPIToken(plaintext string, now time.Time) (userID string, ok bool) {
	if !strings.HasPrefix(plaintext, TokenPrefix) {
		return "", false
	}
	want := HashToken(plaintext)
	for _, t := range m.APITokens.List() {
		if t.SecretHash == "" || !t.Enabled {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(t.SecretHash), []byte(want)) != 1 {
			continue
		}
		if t.Expire != "" {
			if exp, err := time.Parse(time.RFC3339, t.Expire); err == nil && now.After(exp) {
				return "", false
			}
		}
		return t.UserID, true
	}
	return "", false
}
