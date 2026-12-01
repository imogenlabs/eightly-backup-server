package datastore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/cloud"
)

func post(mux http.Handler, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec
}

func TestRecoveryKeyDownloadsTheDatastoreKey(t *testing.T) {
	h, mux := runNowFixture(t, "keyed")
	if rec := post(mux, "/api/datastores/keyed/recovery-key", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("no key yet: got %d %s, want 404", rec.Code, rec.Body.String())
	}
	mk, err := chunkfmt.LoadOrCreateMasterKey(h.mgr.Get("keyed").Path)
	if err != nil {
		t.Fatal(err)
	}
	rec := post(mux, "/api/datastores/keyed/recovery-key", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "keyed-recovery-key.txt") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", rec.Header())
	}
	got, err := chunkfmt.ParseRecoveryKey(rec.Body.String())
	if err != nil || !chunkfmt.EqualKeys(got, mk) {
		t.Fatalf("downloaded key does not match the datastore's: %v", err)
	}
}

func TestCloudImportAnswers(t *testing.T) {
	mk, _ := chunkfmt.GenerateMasterKey()
	keyFile, _ := json.Marshal(map[string]string{"recovery_key": chunkfmt.FormatRecoveryKey("x", mk)})
	body := string(keyFile)
	cases := []struct {
		name string
		res  *cloud.ImportResult
		err  error
		want int
	}{
		{"ok", &cloud.ImportResult{SnapshotsImported: 2}, nil, http.StatusOK},
		{"wrong key", nil, cloud.ErrWrongKey, http.StatusBadRequest},
		{"other key in datastore", nil, chunkfmt.ErrKeyMismatch, http.StatusConflict},
		{"a snapshot failed", &cloud.ImportResult{SnapshotsImported: 1, Errors: []string{lostSnapshot}}, nil, http.StatusBadGateway},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, mux := runNowFixture(t, "fresh")
			var gotKey chunkfmt.MasterKey
			h.importFromCloud = func(_ context.Context, _ string, _ cloud.Target, k chunkfmt.MasterKey, _ func(int, int, string)) (*cloud.ImportResult, error) {
				gotKey = k
				return c.res, c.err
			}
			rec := post(mux, "/api/datastores/fresh/cloud-import?target=bucket", body)
			if rec.Code != c.want {
				t.Fatalf("got %d %s, want %d", rec.Code, rec.Body.String(), c.want)
			}
			if !chunkfmt.EqualKeys(gotKey, mk) {
				t.Fatal("the import was not handed the key that was sent")
			}
		})
	}
}

func TestCloudImportRefusesBadInput(t *testing.T) {
	_, mux := runNowFixture(t, "fresh")
	if rec := post(mux, "/api/datastores/fresh/cloud-import?target=bucket", `{"recovery_key": "nope"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("bad key: got %d", rec.Code)
	}
	if rec := post(mux, "/api/datastores/fresh/cloud-import?target=missing", `{"recovery_key": "`+strings.Repeat("ab", 32)+`"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown target: got %d", rec.Code)
	}
}
