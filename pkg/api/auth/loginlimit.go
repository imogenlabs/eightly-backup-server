package auth

import (
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// loginLimiter throttles failed login attempts per client IP and per target
// username (SA-017). It uses a simple exponential backoff: once an identity
// crosses lockoutThreshold consecutive failures it is locked out for a window
// that doubles with each subsequent lockout, capped at maxLockout. A successful
// login clears that identity's counter. Bursts past burstAlertThreshold emit a
// loud log line so an operator (or a log-scraping alert) can react.
//
// State is in-memory and keyed by string; entries idle past entryTTL are reaped
// so the maps don't grow unbounded under a spray attack.
type loginLimiter struct {
	mu  sync.Mutex
	ips map[string]*attemptState
	usr map[string]*attemptState
	now func() time.Time // injectable for tests
}

type attemptState struct {
	failures    int
	lockUntil   time.Time
	lockoutNum  int // how many times this identity has been locked out
	lastSeen    time.Time
	alerted     int       // failures count at last alert, to rate-limit alerts
	lastFailLog time.Time // last time a per-failure detection line was emitted (EBS-123)
}

const (
	lockoutThreshold    = 5
	baseLockout         = 30 * time.Second
	maxLockout          = 15 * time.Minute
	burstAlertThreshold = 10
	entryTTL            = 30 * time.Minute
	// failLogInterval rate-limits the per-failure detection line (EBS-123) so a
	// flood of guesses against one identity emits at most one low-severity line
	// per interval after the first — the loud burst (10) and lockout (5) lines
	// still fire on top. The very first failure of a fresh streak always logs.
	failLogInterval = 5 * time.Second
)

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		ips: make(map[string]*attemptState),
		usr: make(map[string]*attemptState),
		now: time.Now,
	}
}

// allow reports whether a login attempt from ip targeting username may proceed.
// If not, it also returns the Retry-After value (seconds, as a string).
func (l *loginLimiter) allow(ip, username string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.reap(now)

	if retry, locked := lockedFor(l.ips[ip], now); locked {
		return retry, false
	}
	if retry, locked := lockedFor(l.usr[normUser(username)], now); locked {
		return retry, false
	}
	return "", true
}

func lockedFor(s *attemptState, now time.Time) (string, bool) {
	if s == nil || !now.Before(s.lockUntil) {
		return "", false
	}
	secs := int(s.lockUntil.Sub(now).Seconds()) + 1
	return strconv.Itoa(secs), true
}

// recordFailure registers a failed attempt for both the IP and the username and
// arms a lockout once the threshold is crossed.
func (l *loginLimiter) recordFailure(ip, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.bump(l.ips, ip, now, "ip")
	l.bump(l.usr, normUser(username), now, "user")
}

func (l *loginLimiter) bump(m map[string]*attemptState, key string, now time.Time, kind string) {
	if key == "" {
		return
	}
	s := m[key]
	if s == nil {
		s = &attemptState{}
		m[key] = s
	}
	s.failures++
	s.lastSeen = now

	// Per-failure detection line (EBS-123 / T1078). The burst (10) and lockout
	// (5) lines below only fire once a streak crosses those floors; a single, or
	// low-and-slow sub-threshold, credential probe was previously invisible. Emit
	// a low-severity [SECURITY] auth.login_failed for every failed attempt — the
	// first of a fresh streak always, then rate-limited to one per failLogInterval
	// so a rapid spray doesn't flood the journal (the loud burst line covers that).
	if s.failures == 1 || now.Sub(s.lastFailLog) >= failLogInterval {
		log.Printf("[auth][SECURITY] auth.login_failed severity=low %s=%q failures=%d reason=%q (EBS-123)",
			kind, key, s.failures, "failed login below lockout threshold")
		s.lastFailLog = now
	}

	if s.failures >= burstAlertThreshold && s.failures != s.alerted {
		log.Printf("[auth][SECURITY] login brute-force suspected: %d consecutive failures for %s %q (SA-017)",
			s.failures, kind, key)
		s.alerted = s.failures
	}

	if s.failures >= lockoutThreshold {
		s.lockoutNum++
		d := baseLockout << uint(s.lockoutNum-1)
		if d > maxLockout || d <= 0 {
			d = maxLockout
		}
		s.lockUntil = now.Add(d)
		s.failures = 0 // reset the streak; lockoutNum keeps the backoff growing
		log.Printf("[auth][SECURITY] locked out %s %q for %s after repeated failures (SA-017)",
			kind, key, d)
	}
}

// recordSuccess clears the counters for a successful login.
func (l *loginLimiter) recordSuccess(ip, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.ips, ip)
	delete(l.usr, normUser(username))
}

func (l *loginLimiter) reap(now time.Time) {
	for k, s := range l.ips {
		if now.Sub(s.lastSeen) > entryTTL && now.After(s.lockUntil) {
			delete(l.ips, k)
		}
	}
	for k, s := range l.usr {
		if now.Sub(s.lastSeen) > entryTTL && now.After(s.lockUntil) {
			delete(l.usr, k)
		}
	}
}

func normUser(u string) string {
	return strings.ToLower(strings.TrimSpace(u))
}

// clientIP returns the best-effort client IP for rate-limiting. It prefers the
// left-most X-Forwarded-For entry (EBS runs behind a Cloudflare tunnel /
// reverse proxy in production) and falls back to the TCP peer. This is used only
// for throttling, never for authorization, so spoofing it merely lets an
// attacker rate-limit themselves under a chosen key — the per-username limiter
// still bites.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}
