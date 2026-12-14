package backup

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const (
	// RecoveryKeyConfirmDomain namespaces the recovery-key confirmation HMAC.
	RecoveryKeyConfirmDomain = "ebs-recovery-key-confirm-v1"
	// RecoveryKeyChallengeBytes is the random challenge size in bytes.
	RecoveryKeyChallengeBytes = 32
	// RecoveryKeyChallengeTTL is how long an issued challenge stays valid.
	RecoveryKeyChallengeTTL = 5 * time.Minute
	// RecoveryKeyConfirmLimit is the max confirm attempts per datastore per window.
	RecoveryKeyConfirmLimit = 5
	// RecoveryKeyConfirmWindow is the rate-limit window for confirm attempts.
	RecoveryKeyConfirmWindow = 15 * time.Minute

	maxPendingChallenges = 1024
	confirmLimiterTTL    = 30 * time.Minute
)

// RecoveryKeyConfirmMAC computes the expected HMAC-SHA256 for proving
// possession of a datastore's recovery key without sending the key:
//
//	HMAC-SHA256(key = mk, message = "ebs-recovery-key-confirm-v1" || datastore || 0x00 || challenge)
func RecoveryKeyConfirmMAC(mk chunkfmt.MasterKey, datastoreName string, challenge []byte) []byte {
	mac := hmac.New(sha256.New, mk[:])
	mac.Write([]byte(RecoveryKeyConfirmDomain))
	mac.Write([]byte(datastoreName))
	mac.Write([]byte{0x00})
	mac.Write(challenge)
	return mac.Sum(nil)
}

// VerifyRecoveryKeyConfirmMAC checks gotMAC against the expected confirmation
// HMAC in constant time.
func VerifyRecoveryKeyConfirmMAC(mk chunkfmt.MasterKey, datastoreName string, challenge, gotMAC []byte) bool {
	if len(gotMAC) != sha256.Size || len(challenge) != RecoveryKeyChallengeBytes {
		return false
	}
	expected := RecoveryKeyConfirmMAC(mk, datastoreName, challenge)
	return hmac.Equal(gotMAC, expected)
}

type recoveryChallenge struct {
	datastore string
	bytes     []byte
	expiresAt time.Time
}

// RecoveryKeyChallengeStore holds single-use, short-lived confirmation
// challenges in memory.
type RecoveryKeyChallengeStore struct {
	mu      sync.Mutex
	entries map[string]recoveryChallenge
	now     func() time.Time
}

// NewRecoveryKeyChallengeStore creates a challenge store using time.Now.
func NewRecoveryKeyChallengeStore() *RecoveryKeyChallengeStore {
	return NewRecoveryKeyChallengeStoreWithClock(time.Now)
}

// NewRecoveryKeyChallengeStoreWithClock creates a challenge store with a
// swappable clock (for tests).
func NewRecoveryKeyChallengeStoreWithClock(now func() time.Time) *RecoveryKeyChallengeStore {
	if now == nil {
		now = time.Now
	}
	return &RecoveryKeyChallengeStore{
		entries: make(map[string]recoveryChallenge),
		now:     now,
	}
}

// Issue creates a fresh random 32-byte challenge and id bound to datastoreName.
func (s *RecoveryKeyChallengeStore) Issue(datastoreName string) (id string, challenge []byte, err error) {
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", nil, fmt.Errorf("generate challenge id: %w", err)
	}
	chal := make([]byte, RecoveryKeyChallengeBytes)
	if _, err := rand.Read(chal); err != nil {
		return "", nil, fmt.Errorf("generate challenge bytes: %w", err)
	}
	id = hex.EncodeToString(idBytes[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.reapLocked(now)
	if len(s.entries) >= maxPendingChallenges {
		s.evictOldestLocked()
	}
	stored := make([]byte, len(chal))
	copy(stored, chal)
	s.entries[id] = recoveryChallenge{
		datastore: datastoreName,
		bytes:     stored,
		expiresAt: now.Add(RecoveryKeyChallengeTTL),
	}
	return id, chal, nil
}

// Consume removes and returns the challenge for id if it exists, belongs to
// datastoreName, and has not expired. A challenge is always single-use.
func (s *RecoveryKeyChallengeStore) Consume(datastoreName, id string) ([]byte, bool) {
	if id == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.reapLocked(now)

	entry, ok := s.entries[id]
	if !ok {
		return nil, false
	}
	if entry.datastore != datastoreName {
		return nil, false
	}
	delete(s.entries, id)
	if now.After(entry.expiresAt) {
		return nil, false
	}
	out := make([]byte, len(entry.bytes))
	copy(out, entry.bytes)
	return out, true
}

func (s *RecoveryKeyChallengeStore) reapLocked(now time.Time) {
	for k, e := range s.entries {
		if now.After(e.expiresAt) {
			delete(s.entries, k)
		}
	}
}

func (s *RecoveryKeyChallengeStore) evictOldestLocked() {
	var oldestKey string
	var oldestExp time.Time
	first := true
	for k, e := range s.entries {
		if first || e.expiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = e.expiresAt
			first = false
		}
	}
	if !first {
		delete(s.entries, oldestKey)
	}
}

type confirmLimitState struct {
	windowStart time.Time
	count       int
	lastSeen    time.Time
}

// RecoveryKeyConfirmLimiter throttles recovery key confirmation attempts per
// datastore: at most RecoveryKeyConfirmLimit attempts per
// RecoveryKeyConfirmWindow.
type RecoveryKeyConfirmLimiter struct {
	mu     sync.Mutex
	stores map[string]*confirmLimitState
	now    func() time.Time
}

// NewRecoveryKeyConfirmLimiter creates a limiter using time.Now.
func NewRecoveryKeyConfirmLimiter() *RecoveryKeyConfirmLimiter {
	return NewRecoveryKeyConfirmLimiterWithClock(time.Now)
}

// NewRecoveryKeyConfirmLimiterWithClock creates a limiter with a swappable
// clock (for tests).
func NewRecoveryKeyConfirmLimiterWithClock(now func() time.Time) *RecoveryKeyConfirmLimiter {
	if now == nil {
		now = time.Now
	}
	return &RecoveryKeyConfirmLimiter{
		stores: make(map[string]*confirmLimitState),
		now:    now,
	}
}

// Allow reports whether another confirmation attempt for datastoreName may
// proceed. When denied, it returns a Retry-After header value in seconds.
func (l *RecoveryKeyConfirmLimiter) Allow(datastoreName string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.reapLocked(now)

	st := l.stores[datastoreName]
	if st == nil {
		st = &confirmLimitState{windowStart: now}
		l.stores[datastoreName] = st
	}
	if now.Sub(st.windowStart) >= RecoveryKeyConfirmWindow {
		st.windowStart = now
		st.count = 0
	}
	st.lastSeen = now
	if st.count >= RecoveryKeyConfirmLimit {
		retry := int(RecoveryKeyConfirmWindow.Seconds()-now.Sub(st.windowStart).Seconds()) + 1
		if retry < 1 {
			retry = 1
		}
		return strconv.Itoa(retry), false
	}
	st.count++
	return "", true
}

func (l *RecoveryKeyConfirmLimiter) reapLocked(now time.Time) {
	for k, st := range l.stores {
		if now.Sub(st.lastSeen) > confirmLimiterTTL {
			delete(l.stores, k)
		}
	}
}
