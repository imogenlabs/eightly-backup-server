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
