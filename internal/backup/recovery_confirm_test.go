package backup

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestRecoveryKeyConfirmMAC_Vector(t *testing.T) {
	var fixed chunkfmt.MasterKey
	for i := range fixed {
		fixed[i] = byte(i*7 + 3)
	}
	challenge := make([]byte, RecoveryKeyChallengeBytes)
	for i := range challenge {
		challenge[i] = byte(i + 1)
	}

	mac := RecoveryKeyConfirmMAC(fixed, "production", challenge)
	t.Logf("Challenge base64: %s", base64.StdEncoding.EncodeToString(challenge))
	t.Logf("Expected MAC base64: %s", base64.StdEncoding.EncodeToString(mac))

	if !VerifyRecoveryKeyConfirmMAC(fixed, "production", challenge, mac) {
		t.Fatal("VerifyRecoveryKeyConfirmMAC failed for matching MAC")
	}
	if VerifyRecoveryKeyConfirmMAC(fixed, "other-store", challenge, mac) {
		t.Fatal("VerifyRecoveryKeyConfirmMAC accepted MAC for wrong datastore")
	}
	wrongKey := fixed
	wrongKey[0] ^= 0x01
	if VerifyRecoveryKeyConfirmMAC(wrongKey, "production", challenge, mac) {
		t.Fatal("VerifyRecoveryKeyConfirmMAC accepted MAC for wrong key")
	}
}

func TestRecoveryKeyChallengeStore_SingleUseAndExpiry(t *testing.T) {
	cur := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	store := NewRecoveryKeyChallengeStoreWithClock(func() time.Time { return cur })

	id, chal, err := store.Issue("main")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(chal) != RecoveryKeyChallengeBytes {
		t.Fatalf("challenge len = %d, want %d", len(chal), RecoveryKeyChallengeBytes)
	}

	// Wrong datastore must not consume it.
	if _, ok := store.Consume("other", id); ok {
		t.Fatal("Consume succeeded for wrong datastore")
	}

	// First consume succeeds.
	got, ok := store.Consume("main", id)
	if !ok {
		t.Fatal("Consume failed on valid challenge")
	}
	if string(got) != string(chal) {
		t.Fatal("Consume returned different bytes")
	}

	// Second consume fails (single use).
	if _, ok := store.Consume("main", id); ok {
		t.Fatal("Consume succeeded twice on single-use challenge")
	}

	// Expired challenge fails.
	id2, _, err := store.Issue("main")
	if err != nil {
		t.Fatalf("Issue 2: %v", err)
	}
	cur = cur.Add(RecoveryKeyChallengeTTL + time.Second)
	if _, ok := store.Consume("main", id2); ok {
		t.Fatal("Consume succeeded on expired challenge")
	}
}

func TestRecoveryKeyConfirmLimiter(t *testing.T) {
	cur := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	lim := NewRecoveryKeyConfirmLimiterWithClock(func() time.Time { return cur })

	for i := 0; i < RecoveryKeyConfirmLimit; i++ {
		if _, ok := lim.Allow("main"); !ok {
			t.Fatalf("attempt %d unexpectedly denied", i+1)
		}
	}
	if retry, ok := lim.Allow("main"); ok || retry == "" {
		t.Fatalf("6th attempt = (%q, %v), want denied with Retry-After", retry, ok)
	}
	// Another datastore is independent.
	if _, ok := lim.Allow("other"); !ok {
		t.Fatal("independent datastore was rate-limited")
	}
	// Window resets after 15 minutes.
	cur = cur.Add(RecoveryKeyConfirmWindow)
	if _, ok := lim.Allow("main"); !ok {
		t.Fatal("attempt after window reset was denied")
	}
}
