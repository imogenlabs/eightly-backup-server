package checks

import (
	"strconv"
	"sync"
	"time"
)

// reportLimiter throttles check reports per API token: at most reportBurst
// reports per reportWindow. Idle entries are reaped so memory stays bounded.
type reportLimiter struct {
	mu     sync.Mutex
	tokens map[string]*reportLimitState
	now    func() time.Time // swappable for tests
}

type reportLimitState struct {
	windowStart time.Time
	count       int
	lastSeen    time.Time
}

const (
	reportBurst  = 30
	reportWindow = time.Hour
	reportTTL    = 2 * time.Hour
)

func newReportLimiter() *reportLimiter {
	return &reportLimiter{
		tokens: make(map[string]*reportLimitState),
		now:    time.Now,
	}
}

// allow reports whether a check report from tokenName may proceed. When denied,
// it returns the Retry-After value in seconds.
func (l *reportLimiter) allow(tokenName string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.reap(now)

	s := l.tokens[tokenName]
	if s == nil {
		s = &reportLimitState{windowStart: now}
		l.tokens[tokenName] = s
	}
	if now.Sub(s.windowStart) >= reportWindow {
		s.windowStart = now
		s.count = 0
	}
	s.lastSeen = now
	if s.count >= reportBurst {
		retry := int(reportWindow.Seconds()-now.Sub(s.windowStart).Seconds()) + 1
		if retry < 1 {
			retry = 1
		}
		return strconv.Itoa(retry), false
	}
	s.count++
	return "", true
}

func (l *reportLimiter) reap(now time.Time) {
	for k, s := range l.tokens {
		if now.Sub(s.lastSeen) > reportTTL {
			delete(l.tokens, k)
		}
	}
}
