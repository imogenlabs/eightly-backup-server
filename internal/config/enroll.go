package config

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"time"
)

// EnrollTokenPrefix marks a single-use agent enrollment token.
const EnrollTokenPrefix = "ebsenr_"

// EnrollToken is a short-lived, single-use token an admin mints so a new agent
// can exchange it for its own scoped API token without copying a long-lived
// credential onto the host.
type EnrollToken struct {
	Name       string    `json:"name"`
	SecretHash string    `json:"secret_hash,omitempty"`
	UserID     string    `json:"userid"` // admin who minted it; the issued agent token inherits this scope
	Expire     string    `json:"expire"`
	Used       bool      `json:"used"`
	UsedBy     string    `json:"used_by,omitempty"`
	Comment    string    `json:"comment"`
	CreatedAt  time.Time `json:"created_at"`
}

func (t EnrollToken) getName() string { return t.Name }

// GenerateEnrollToken returns a new plaintext enrollment token and its storage hash.
func GenerateEnrollToken() (plaintext, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	plaintext = EnrollTokenPrefix + hex.EncodeToString(b)
	return plaintext, HashToken(plaintext), nil
}

// ConsumeEnrollToken validates a single-use enrollment token and marks it used
// in the same operation. Returns the minting admin's user ID + ok. Fails for
// malformed, unknown, expired, or already-used tokens.
func (m *Manager) ConsumeEnrollToken(plaintext, agent string, now time.Time) (userID string, ok bool) {
	if !strings.HasPrefix(plaintext, EnrollTokenPrefix) {
		return "", false
	}
	// Consuming is a read-modify-write spanning two separately-locked store
	// calls (List, then Update), so the store's own lock cannot make it atomic.
	// Serialize the whole check-and-set here or concurrent enrollments can each
	// observe Used==false and mint an agent token from one single-use token
	// (EBS-147). This is the only place that sets Used.
	m.enrollMu.Lock()
	defer m.enrollMu.Unlock()

	want := HashToken(plaintext)
	for _, t := range m.EnrollTokens.List() {
		if t.SecretHash == "" || t.Used {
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
		t.Used = true
		t.UsedBy = agent
		if _, err := m.EnrollTokens.Update(t.Name, t); err != nil {
			return "", false
		}
		return t.UserID, true
	}
	return "", false
}
