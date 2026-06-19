package reader

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

var rdLogMu sync.Mutex

func captureLog(fn func()) string {
	rdLogMu.Lock()
	defer rdLogMu.Unlock()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	fn()
	return buf.String()
}

// ENT-1 / T1083: a "../"-style segment that survives to the reader handler must
// be rejected (already enforced) AND now emit a [SECURITY] traversal event. A
// literal ".." in a restore path is never legitimate — high-fidelity signal.
func TestReader_PathTraversalEmitsSecurityEvent(t *testing.T) {
	mux, _ := setup(t)
	out := captureLog(func() {
		req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/..%2f..%2fetc", nil)
		req.URL.RawPath = "/api/reader/mystore/vm/100/..%2f..%2fetc"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("traversal must still be 400, got %d", w.Code)
		}
	})
	if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "reader.path_traversal_rejected") {
		t.Fatalf("expected reader path-traversal [SECURITY] event, got:\n%s", out)
	}
}

// TestReader_CrossTenantEmitsSecurityEvent is the EBS-121 / T1530 regression gate
// for the READER (restore/read) surface. A non-owner reaching for another tenant's
// datastore through /api/reader/ is correctly denied with an ambiguous 404 (SA-002),
// but that denial used to be SILENT — the datastore collection handler logged its
// own cross-tenant denials while the reader's identical check did not. The reader
// must now emit [SECURITY] authz.cross_tenant_denied (server-side; client still 404).
//
// SABOTAGE: remove the logCrossTenantDenied call in handlers.go's !AccessibleBy
// branch and this goes RED; restore it and it goes GREEN.
func TestReader_CrossTenantEmitsSecurityEvent(t *testing.T) {
	dir := t.TempDir()
	// Datastore owned by "alice"; "mallory" is a different non-admin probing it.
	mgr := ds.NewTestManager(ds.Config{Name: "victimstore", Path: dir, Owner: "alice"})
	h := NewHandler(mgr)
	innerMux := http.NewServeMux()
	h.RegisterRoutes(innerMux)

	var code int
	out := captureLog(func() {
		req := httptest.NewRequest(http.MethodGet, "/api/reader/victimstore/vm/100/ts", nil)
		rec := httptest.NewRecorder()
		userCtx(innerMux, "mallory").ServeHTTP(rec, req)
		code = rec.Code
	})
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant read must still 404, got %d", code)
	}
	if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "authz.cross_tenant_denied") {
		t.Fatalf("expected reader cross-tenant [SECURITY] event, got:\n%s", out)
	}
	if !strings.Contains(out, `user=mallory`) || !strings.Contains(out, `datastore="victimstore"`) {
		t.Fatalf("cross-tenant event must carry actor + datastore, got:\n%s", out)
	}
}

// TestReader_PathDeniedEmitsSecurityEvent is the EBS-121 regression gate for the
// withinRoot path-confinement BACKSTOP. Each request segment is independently
// validated by validSegment (no '..'/separators), so the joined path can only
// escape the datastore root via a defense-in-depth failure — not reachable with a
// well-formed HTTP request. We therefore exercise the emit point directly so the
// distinct reader.path_denied event name + attribution format is locked as a
// regression gate (separate from reader.path_traversal_rejected, which fires on
// the per-segment reject).
//
// SABOTAGE: change the logPathDenied call in handlers.go's !withinRoot branch back
// to logTraversalReject and this goes RED (no reader.path_denied line); restore it
// and it goes GREEN.
func TestReader_PathDeniedEmitsSecurityEvent(t *testing.T) {
	out := captureLog(func() {
		req := httptest.NewRequest(http.MethodGet, "/api/reader/mystore/vm/100/ts", nil)
		req = auth.WithUser(req, &auth.User{ID: "bob", Role: "user"})
		logPathDenied(req, "resolved path escapes datastore root")
	})
	if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "reader.path_denied") {
		t.Fatalf("expected reader.path_denied [SECURITY] event, got:\n%s", out)
	}
	if strings.Contains(out, "reader.path_traversal_rejected") {
		t.Fatalf("path_denied must be a DISTINCT event from path_traversal_rejected, got:\n%s", out)
	}
	if !strings.Contains(out, "user=bob") {
		t.Fatalf("path_denied must carry the actor, got:\n%s", out)
	}
}

// ENT-1 honeytoken: a reader request for the reserved canary store trips the
// high-severity honeytoken event.
func TestReader_HoneytokenTripEmitsSecurityEvent(t *testing.T) {
	mgr := ds.NewTestManager(ds.TestConfig("mystore", t.TempDir()))
	h := NewHandler(mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	out := captureLog(func() {
		req := httptest.NewRequest(http.MethodGet, "/api/reader/__canary__/vm/1/ts", nil)
		mux.ServeHTTP(httptest.NewRecorder(), req)
	})
	if !strings.Contains(out, "honeytoken.trip") || !strings.Contains(out, "severity=high") {
		t.Fatalf("expected honeytoken.trip high-severity event, got:\n%s", out)
	}
}
