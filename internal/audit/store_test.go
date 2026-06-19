package audit

import (
	"path/filepath"
	"testing"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.db")
	s, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func record(t *testing.T, s *Store, event, reason string) {
	t.Helper()
	if err := s.Record(Event{Event: event, User: "alice", IP: "10.0.0.1", Method: "GET", Path: "/api/x", Reason: reason}); err != nil {
		t.Fatalf("Record(%s): %v", event, err)
	}
}

func TestRecordAndQuery(t *testing.T) {
	s := newTestStore(t)
	record(t, s, "auth.unauthenticated", "no cookie")
	record(t, s, "csrf.rejected", "bad token")
	record(t, s, "authz.rbac_denied", "user hit admin route")

	entries, err := s.Query(10)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("want 3 entries, got %d", len(entries))
	}
	// Newest first.
	if entries[0].Event != "authz.rbac_denied" {
		t.Errorf("want newest-first ordering, got %q first", entries[0].Event)
	}
	if entries[0].Severity != "info" {
		t.Errorf("default severity should be info, got %q", entries[0].Severity)
	}
}

func TestQueryLimitDefaultsAndCaps(t *testing.T) {
	s := newTestStore(t)
	for i := 0; i < 5; i++ {
		record(t, s, "auth.unauthenticated", "probe")
	}
	got, err := s.Query(2)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("limit=2 should return 2, got %d", len(got))
	}
}

func TestVerifyAuditChainIntact(t *testing.T) {
	s := newTestStore(t)
	for i := 0; i < 20; i++ {
		record(t, s, "auth.session_revoked", "stale token version")
	}
	res, err := s.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !res.OK {
		t.Fatalf("chain should be intact, got broken at id=%d: %s", res.BrokenAtID, res.BrokenReason)
	}
	if res.Rows != 20 {
		t.Errorf("want 20 chained rows, got %d", res.Rows)
	}
}

// TestSabotageTamperRow proves the verifier flags a row whose contents were
// altered out-of-band (the canonical tamper attack — an attacker with DB write
// access rewriting an event to hide their tracks).
func TestSabotageTamperRow(t *testing.T) {
	s := newTestStore(t)
	for i := 0; i < 5; i++ {
		record(t, s, "honeytoken.trip", "canary touched")
	}
	// Sanity: intact before tampering.
	if res, _ := s.VerifyAuditChain(); !res.OK {
		t.Fatalf("precondition: chain should be intact, got broken at %d", res.BrokenAtID)
	}

	// Tamper: rewrite an interior row's reason directly, leaving its row_hash
	// stale. This simulates an attacker editing the SQLite file.
	if _, err := s.db.Exec(`UPDATE audit_log SET reason = ? WHERE id = ?`, "nothing to see here", 3); err != nil {
		t.Fatalf("tamper exec: %v", err)
	}

	res, err := s.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if res.OK {
		t.Fatal("SABOTAGE FAILED: verifier did not detect the altered row")
	}
	if res.BrokenAtID != 3 {
		t.Errorf("want break flagged at id=3, got id=%d (%s)", res.BrokenAtID, res.BrokenReason)
	}
}

// TestSabotageDeleteRow proves the verifier flags a deleted interior row (the
// other half of the tamper attack — removing an event entirely).
func TestSabotageDeleteRow(t *testing.T) {
	s := newTestStore(t)
	for i := 0; i < 6; i++ {
		record(t, s, "authz.rbac_denied", "probe")
	}
	if res, _ := s.VerifyAuditChain(); !res.OK {
		t.Fatalf("precondition: chain should be intact, got broken at %d", res.BrokenAtID)
	}

	// Delete an interior row. The row AFTER it still carries that row's hash as
	// its prev_hash, which no longer matches the new prior row → chain breaks.
	if _, err := s.db.Exec(`DELETE FROM audit_log WHERE id = ?`, 3); err != nil {
		t.Fatalf("delete exec: %v", err)
	}

	res, err := s.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if res.OK {
		t.Fatal("SABOTAGE FAILED: verifier did not detect the deleted row")
	}
	if res.BrokenAtID != 4 {
		t.Errorf("want break flagged at id=4 (the row after the gap), got id=%d (%s)", res.BrokenAtID, res.BrokenReason)
	}
}

// TestBackwardCompatLegacyRows proves rows written before the chain existed
// (row_hash = '') form a genesis prefix that's skipped, and new chained rows
// anchored after them verify cleanly.
func TestBackwardCompatLegacyRows(t *testing.T) {
	s := newTestStore(t)
	// Two legacy rows with no chain hashes (as if written by an older binary).
	for i := 0; i < 2; i++ {
		if _, err := s.db.Exec(
			`INSERT INTO audit_log (event, severity, user, ip, method, path, reason, prev_hash, row_hash)
			 VALUES ('legacy.event','info','bob','127.0.0.1','GET','/old','',' ','')`); err != nil {
			t.Fatalf("insert legacy: %v", err)
		}
	}
	// Now record chained rows the normal way.
	for i := 0; i < 3; i++ {
		record(t, s, "auth.unauthenticated", "probe")
	}

	res, err := s.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !res.OK {
		t.Fatalf("chain should be OK with a legacy prefix, broke at id=%d: %s", res.BrokenAtID, res.BrokenReason)
	}
	if res.Skipped != 2 {
		t.Errorf("want 2 skipped legacy rows, got %d", res.Skipped)
	}
	if res.Rows != 3 {
		t.Errorf("want 3 chained rows, got %d", res.Rows)
	}
}

func TestDefaultStoreHook(t *testing.T) {
	// Record on a nil default is a no-op (must not panic).
	SetDefault(nil)
	Record(Event{Event: "noop"})

	s := newTestStore(t)
	SetDefault(s)
	t.Cleanup(func() { SetDefault(nil) })
	Record(Event{Event: "via.default", User: "carol"})

	entries, err := s.Query(10)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(entries) != 1 || entries[0].Event != "via.default" {
		t.Fatalf("default-store Record did not persist: %+v", entries)
	}
}
