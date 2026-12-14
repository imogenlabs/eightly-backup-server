package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log"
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

// VerifyAPIToken resolves a plaintext bearer token to its owning user ID and
// the role the token grants. Returns ok=false for malformed, unknown, disabled,
// or expired tokens. The returned role is the token's stamped scope (defaulting
// to "user" when unset); the caller must additionally clamp it to the live
// owner's role so a token can never out-rank its owner.
func (m *Manager) VerifyAPIToken(plaintext string, now time.Time) (userID, role string, ok bool) {
	uid, r, _, ok := m.VerifyAPITokenInfo(plaintext, now)
	return uid, r, ok
}

// VerifyAPITokenInfo resolves a plaintext bearer token to its owning user ID,
// stamped role, and token name. Returns ok=false for malformed, unknown,
// disabled, or expired tokens.
func (m *Manager) VerifyAPITokenInfo(plaintext string, now time.Time) (userID, role, name string, ok bool) {
	if !strings.HasPrefix(plaintext, TokenPrefix) {
		return "", "", "", false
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
			exp, err := time.Parse(time.RFC3339, t.Expire)
			if err != nil {
				// Fail closed: an unparseable expiry must never be treated as
				// non-expiring (that would let a corrupt/tampered timestamp
				// grant a permanent token). Reject the token. (EBS-113)
				log.Printf("[auth] rejecting API token %q (id=%s): unparseable expiry %q: %v", t.Name, t.TokenID, t.Expire, err)
				return "", "", "", false
			}
			if now.After(exp) {
				return "", "", "", false
			}
		}
		r := t.Role
		if r == "" {
			r = "user"
		}
		return t.UserID, r, t.Name, true
	}
	return "", "", "", false
}
