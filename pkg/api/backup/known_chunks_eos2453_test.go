package backup

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"

	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
)

// EOS-2453. An Eight.ly OS box uploads its .didx as bare 40-byte entries. The
// known-chunks handler read only the headered form and skipped anything else in
// silence, so it told every box "you have nothing" and each backup re-sent
// every chunk it had already sent: no deduplication between runs.
func TestEOS2453_KnownChunksReadsTheIndexAnOSBoxUploads(t *testing.T) {
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("test-store", dir))
	sessions := session.NewSessionManager(mgr)
	t.Cleanup(sessions.Close)
	h := NewHandler(sessions, mgr)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := adminCtx(mux)

	a := sha256.Sum256([]byte("chunk a"))
	b := sha256.Sum256([]byte("chunk b"))
	var idx []byte
	var end uint64
	for _, d := range [][32]byte{a, b} {
		end += 262148
		e := make([]byte, 40)
		binary.LittleEndian.PutUint64(e[0:8], end)
		copy(e[8:], d[:])
		idx = append(idx, e...)
	}
	snap := filepath.Join(dir, "vm", "ce-prod", "2026-09-30T10:43:00Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "ce-prod-20260930-104300.qcow2.didx"), idx, 0o600); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/backup/known-chunks/test-store/vm/ce-prod", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Data []string `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	got := resp.Data
	sort.Strings(got)
	want := []string{hex.EncodeToString(a[:]), hex.EncodeToString(b[:])}
	sort.Strings(want)
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("known chunks = %v, want %v: the server must know what the box already sent", got, want)
	}
}
