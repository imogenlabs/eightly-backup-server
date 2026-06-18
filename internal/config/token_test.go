package config

import (
	"strings"
	"testing"
	"time"
)

func tokenStore(items ...APIToken) *Store[APIToken] {
	return &Store[APIToken]{items: items}
}

func TestGenerateAndHashToken(t *testing.T) {
	pt, hash, err := GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pt, TokenPrefix) {
		t.Errorf("token should be prefixed %q, got %q", TokenPrefix, pt)
	}
	if hash != HashToken(pt) {
		t.Error("returned hash does not match HashToken(plaintext)")
	}
	pt2, _, _ := GenerateAPIToken()
	if pt2 == pt {
		t.Error("two generated tokens collided")
	}
}

func TestVerifyAPIToken(t *testing.T) {
	pt, hash, _ := GenerateAPIToken()
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour).Format(time.RFC3339)
	past := now.Add(-24 * time.Hour).Format(time.RFC3339)

	m := &Manager{APITokens: tokenStore(
		APIToken{Name: "good", UserID: "u1", SecretHash: hash, Enabled: true},
		APIToken{Name: "disabled", UserID: "u2", SecretHash: hash, Enabled: false},
	)}

	if uid, _, ok := m.VerifyAPIToken(pt, now); !ok || uid != "u1" {
		t.Errorf("valid token should resolve to u1, got %q ok=%v", uid, ok)
	}
	if _, _, ok := m.VerifyAPIToken("ebs_deadbeef", now); ok {
		t.Error("unknown token should not verify")
	}
	if _, _, ok := m.VerifyAPIToken("not-a-token", now); ok {
		t.Error("token without prefix should not verify")
	}

	// Expiry honored.
	mExp := &Manager{APITokens: tokenStore(
		APIToken{Name: "exp", UserID: "u1", SecretHash: hash, Enabled: true, Expire: past},
	)}
	if _, _, ok := mExp.VerifyAPIToken(pt, now); ok {
		t.Error("expired token should not verify")
	}
	mLive := &Manager{APITokens: tokenStore(
		APIToken{Name: "live", UserID: "u1", SecretHash: hash, Enabled: true, Expire: future},
	)}
	if _, _, ok := mLive.VerifyAPIToken(pt, now); !ok {
		t.Error("unexpired token should verify")
	}
}
