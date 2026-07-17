package config

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// EBS-147. An enrollment token is single-use: it is the credential that mints a
// per-agent API token, so consuming it twice mints two.
//
// ConsumeEnrollToken read the list (RLock, copies), checked !t.Used, then called
// Update (Lock). Check and set were not atomic, so two concurrent enrollments
// could both observe Used==false and both succeed.
//
// SABOTAGE: remove the m.enrollMu lock in ConsumeEnrollToken -> RED under -race.
func TestConsumeEnrollTokenIsSingleUseUnderConcurrency(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{EnrollTokens: &Store[EnrollToken]{filePath: filepath.Join(dir, "enroll-tokens.json")}}

	plaintext, hash, err := GenerateEnrollToken()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if _, err := m.EnrollTokens.Create(EnrollToken{
		Name:       "once",
		SecretHash: hash,
		UserID:     "admin-1",
		Expire:     time.Now().Add(time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	const racers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0

	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // release them together to maximise overlap
			if _, ok := m.ConsumeEnrollToken(plaintext, "agent", time.Now()); ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()

	if wins != 1 {
		t.Fatalf("single-use token consumed %d times, want exactly 1", wins)
	}
}
