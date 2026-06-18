package agents

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// enrollLimiter throttles the public, token-gated /api/agents/enroll endpoint per
// client IP (SA-028 / EBS-99). The endpoint is unauthenticated (only the
// enrollment token gates it), so without a limiter an attacker could spray
// guesses at the token space. This is a simple per-IP sliding window: at most
// enrollBurst attempts per enrollWindow. State is in-memory and reaped so the map
// can't grow unbounded under a spray.
type enrollLimiter struct {
	mu  sync.Mutex
	ips map[string]*enrollState
	now func() time.Time // injectable for tests
}

type enrollState struct {
	windowStart time.Time
	count       int
	lastSeen    time.Time
}

const (
	enrollBurst  = 10
	enrollWindow = time.Minute
	enrollTTL    = 10 * time.Minute
)

func newEnrollLimiter() *enrollLimiter {
	return &enrollLimiter{ips: make(map[string]*enrollState), now: time.Now}
}

// allow reports whether an enroll attempt from ip may proceed. When it may not,
// it returns the Retry-After value (seconds, as a string).
func (l *enrollLimiter) allow(ip string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.reap(now)

	s := l.ips[ip]
	if s == nil {
		s = &enrollState{windowStart: now}
		l.ips[ip] = s
	}
	if now.Sub(s.windowStart) >= enrollWindow {
		s.windowStart = now
		s.count = 0
	}
	s.lastSeen = now
	if s.count >= enrollBurst {
		retry := int(enrollWindow.Seconds()-now.Sub(s.windowStart).Seconds()) + 1
		if retry < 1 {
			retry = 1
		}
		return strconv.Itoa(retry), false
	}
	s.count++
	return "", true
}

func (l *enrollLimiter) reap(now time.Time) {
	for k, s := range l.ips {
		if now.Sub(s.lastSeen) > enrollTTL {
			delete(l.ips, k)
		}
	}
}

// clientIP returns the best-effort client IP for rate-limiting. It prefers the
// left-most X-Forwarded-For entry (EBS runs behind a Cloudflare tunnel / reverse
// proxy in production) and falls back to the TCP peer. Used only for throttling,
// never for authorization.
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
