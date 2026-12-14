package auth

import (
	"log"
	"net/http"

	"github.com/imogenlabs/eightly-backup-server/internal/audit"
)

// CanaryDatastore is a reserved datastore/backup name that no legitimate flow
// ever creates or reads. Any request that targets it is a honeytoken trip — a
// high-signal indicator that someone is enumerating or probing tenant data.
// Handlers that resolve a datastore-by-name check this before anything else and
// emit a high-severity honeytoken event (see LogHoneytokenTrip).
const CanaryDatastore = "__canary__"

// logSecurityDenial emits a single, consistently-formatted, greppable security
// event at a silent enforcement point. The blue team scrapes journald for the
// "[SECURITY]" tag; every denial below carries the actor, source IP, and the
// request method/path so an analyst can reconstruct who probed what.
//
// Format (stable — log scrapers depend on it):
//
//	[SECURITY] <event> user=<id|anon> ip=<remoteaddr> method=<m> path=<p> reason=<r>
//
// This ADDS observability only; it never changes the enforcement decision the
// caller already made.
func logSecurityDenial(r *http.Request, event, user, reason string) {
	if user == "" {
		user = "anon"
	}
	log.Printf("[SECURITY] %s user=%s ip=%s method=%s path=%s reason=%q",
		event, user, clientIP(r), r.Method, r.URL.Path, reason)
	// EBS-125: also persist to the durable, hash-chained audit store. Best-effort
	// — a store failure is logged inside Record and never affects the decision the
	// caller already made.
	audit.Record(audit.Event{
		Event:  event,
		User:   user,
		IP:     clientIP(r),
		Method: r.Method,
		Path:   r.URL.Path,
		Reason: reason,
	})
}

// LogSecurityEvent records a security denial or refusal to both the journal
// (with the greppable [SECURITY] tag) and the durable security audit store.
func LogSecurityEvent(r *http.Request, event, user, reason string) {
	logSecurityDenial(r, event, user, reason)
}

// LogHoneytokenTrip records a high-severity honeytoken event: a request reached
// for the reserved CanaryDatastore. Exported so other packages (datastore,
// reader) can trip the same tripwire from their own name-resolution paths.
func LogHoneytokenTrip(r *http.Request, user, target string) {
	if user == "" {
		user = "anon"
	}
	reason := "reserved canary datastore touched: " + target
	log.Printf("[SECURITY] honeytoken.trip severity=high user=%s ip=%s method=%s path=%s reason=%q",
		user, clientIP(r), r.Method, r.URL.Path, reason)
	audit.Record(audit.Event{
		Event:    "honeytoken.trip",
		Severity: "high",
		User:     user,
		IP:       clientIP(r),
		Method:   r.Method,
		Path:     r.URL.Path,
		Reason:   reason,
	})
}

// anonOrUser best-effort resolves the actor at a point in the middleware before
// the user context is set: it tries the cookie session, falling back to "anon".
// It must not error or change control flow.
func anonOrUser(s *Service, r *http.Request) string {
	if s != nil && s.Session != nil {
		if uid, _ := s.Session.UserIDFromRequest(r); uid != "" {
			return uid
		}
	}
	return "anon"
}
