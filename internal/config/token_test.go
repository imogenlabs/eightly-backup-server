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

// EBS-113: an unparseable expiry must fail CLOSED. The old code only rejected
// when time.Parse succeeded AND now.After(exp); a malformed/corrupt/tampered
// expiry string slipped through the err==nil guard and was treated as a
// non-expiring token — a permanent credential. Every garbage expiry here must
// be rejected.
func TestVerifyAPIToken_MalformedExpiryFailsClosed(t *testing.T) {
	pt, hash, _ := GenerateAPIToken()
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)

	badExpiries := []string{
		"not-a-timestamp",
		"99999999999",                   // bare epoch, not RFC3339
		"2026-13-45T99:99:99Z",          // out-of-range fields
		"2026-06-05",                    // date only, no time/zone
		"Thu, 05 Jun 2026 12:00:00 GMT", // RFC1123, wrong format
		"garbage",
	}

	for _, bad := range badExpiries {
		m := &Manager{APITokens: tokenStore(
			APIToken{Name: "bad", UserID: "u1", SecretHash: hash, Enabled: true, Expire: bad},
		)}
		if _, _, ok := m.VerifyAPIToken(pt, now); ok {
			t.Errorf("token with unparseable expiry %q must be rejected (fail closed), but it verified", bad)
		}
	}
}

func TestVerifyAPITokenInfo(t *testing.T) {
	pt, hash, _ := GenerateAPIToken()
	now := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)

	m := &Manager{APITokens: tokenStore(
		APIToken{Name: "agent-laptop", UserID: "u1", Role: "user", SecretHash: hash, Enabled: true},
	)}

	uid, role, name, ok := m.VerifyAPITokenInfo(pt, now)
	if !ok || uid != "u1" || role != "user" || name != "agent-laptop" {
		t.Fatalf("VerifyAPITokenInfo = (%q, %q, %q, %v), want (u1, user, agent-laptop, true)", uid, role, name, ok)
	}
	if _, _, _, ok := m.VerifyAPITokenInfo("ebs_wrong", now); ok {
		t.Fatal("unknown token must fail")
	}
}
