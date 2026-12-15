package backup

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
)

// Finding #9: an unsealed backup session must refuse sealed layout filenames
// (seal.blob, seal-archive-NNNN.blob, seal\pieces.didx) so /api/reader/ cannot
// be tricked into treating an unsealed snapshot as sealed.
func TestUnsealedSession_RejectsSealedLayoutUploads(t *testing.T) {
	_, mux := setup(t)

	body, _ := json.Marshal(map[string]any{
		"store":       "test-store",
		"backup_type": "host",
		"backup_id":   "laptop",
		"backup_time": "2026-06-01T10:00:00Z",
		"path_format": chunkfmt.PathFormatEscaped,
	})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("create unsealed session: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	sid := resp.Data.ID

	for _, tc := range []struct {
		action   string
		filename string
	}{
		{"blob", session.SealedHeaderFile},
		{"blob", "seal-archive-0001.blob"},
		{"dynamic-index", session.SealedIndexFile},
	} {
		t.Run(tc.action+"_"+tc.filename, func(t *testing.T) {
			u := "/api/backup/" + sid + "/" + tc.action + "?filename=" + url.QueryEscape(tc.filename)
			req := httptest.NewRequest(http.MethodPost, u, bytes.NewReader([]byte("payload")))
			rw := httptest.NewRecorder()
			mux.ServeHTTP(rw, req)
			if rw.Code != http.StatusBadRequest {
				t.Fatalf("POST %s: want 400, got %d: %s", u, rw.Code, rw.Body.String())
			}
		})
	}
}
