package datastore

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

var dsLogMu sync.Mutex

func captureLog(fn func()) string {
	dsLogMu.Lock()
	defer dsLogMu.Unlock()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	fn()
	return buf.String()
}

func ownedHandler(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "s")
	os.MkdirAll(storePath, 0755)
	configFile := filepath.Join(dir, "datastores.json")
	c := ds.Config{Name: "alicestore", Path: storePath, Owner: "alice"}
	dsMgr := ds.NewTestManagerWithPath(configFile, c)
	h := NewHandler(dsMgr, cfg.NewTestManager(t.TempDir()), nil)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return mux
}

// ENT-1 / T1530: a non-owner probing another tenant's datastore is silently
// 404'd to the client but MUST leave a [SECURITY] cross-tenant trail server-side.
func TestDatastore_CrossTenantDenialEmitsSecurityEvent(t *testing.T) {
	mux := ownedHandler(t)
	out := captureLog(func() {
		req := httptest.NewRequest(http.MethodGet, "/api/datastores/alicestore", nil)
		rec := httptest.NewRecorder()
		userCtx(mux, "mallory").ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-owner must still get 404, got %d", rec.Code)
		}
	})
	if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "authz.cross_tenant_denied") {
		t.Fatalf("expected cross-tenant [SECURITY] event, got:\n%s", out)
	}
}

// ENT-1 honeytoken: touching the reserved canary datastore trips a high-severity
// event even though the store does not exist (caught before the existence check).
func TestDatastore_HoneytokenTripEmitsSecurityEvent(t *testing.T) {
	mux := ownedHandler(t)
	out := captureLog(func() {
		req := httptest.NewRequest(http.MethodGet, "/api/datastores/"+auth.CanaryDatastore, nil)
		rec := httptest.NewRecorder()
		userCtx(mux, "mallory").ServeHTTP(rec, req)
	})
	if !strings.Contains(out, "honeytoken.trip") || !strings.Contains(out, "severity=high") {
		t.Fatalf("expected honeytoken.trip high-severity event, got:\n%s", out)
	}
}
