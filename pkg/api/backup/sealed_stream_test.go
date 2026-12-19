package backup

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
)

func TestSealedStreamSession_Format4EndToEndAndSplitPieceIndexes(t *testing.T) {
	h, mux := setup(t)

	body, _ := json.Marshal(map[string]any{
		"store":       "test-store",
		"backup_type": "host",
		"backup_id":   "nas-big",
		"backup_time": "2026-06-01T14:00:00Z",
		"path_format": session.PathFormatSealedStream,
	})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("create format-4 session: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Success bool `json:"success"`
		Data    struct {
			ID         string `json:"id"`
			PathFormat int    `json:"path_format"`
		} `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Data.PathFormat != session.PathFormatSealedStream {
		t.Fatalf("echoed path_format = %d, want %d", resp.Data.PathFormat, session.PathFormatSealedStream)
	}
	sid := resp.Data.ID

	// Upload two pieces in plain mode and split them across two didx parts.
	piece1 := []byte("format4-sealed-piece-one")
	piece2 := []byte("format4-sealed-piece-two")
	didx1, dig1 := makeSealedDidx(t, [][]byte{piece1})
	didx2, dig2 := makeSealedDidx(t, [][]byte{piece2})

	for i, pair := range []struct {
		dig  string
		data []byte
	}{{dig1[0], piece1}, {dig2[0], piece2}} {
		if rw := uploadChunk(t, mux, sid, pair.dig, "plain", pair.data); rw.Code != http.StatusOK {
			t.Fatalf("chunk %d: want 200, got %d: %s", i, rw.Code, rw.Body.String())
		}
	}

	// Format-4 must reject legacy seal\pieces.didx and accept seal\pieces-0001.didx..0002.didx.
	wBadIdx := httptest.NewRecorder()
	mux.ServeHTTP(wBadIdx, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/dynamic-index?filename="+url.QueryEscape(chunkfmt.SealIndexFile), bytes.NewReader(didx1)))
	if wBadIdx.Code != http.StatusBadRequest {
		t.Fatalf("format-4 legacy didx name: want 400, got %d: %s", wBadIdx.Code, wBadIdx.Body.String())
	}

	for name, data := range map[string][]byte{
		chunkfmt.SealIndexPartName(1): didx1,
		chunkfmt.SealIndexPartName(2): didx2,
	} {
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/dynamic-index?filename="+url.QueryEscape(name), bytes.NewReader(data)))
		if rw.Code != http.StatusOK {
			t.Fatalf("upload %s: want 200, got %d: %s", name, rw.Code, rw.Body.String())
		}
	}

	// Upload seal.blob and archive part.
	for name, data := range map[string][]byte{
		session.SealedHeaderFile: makeValidSealHeaderForAPI(t, 1),
		"seal-archive-0001.blob": []byte("part-1"),
	} {
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/blob?filename="+url.QueryEscape(name), bytes.NewReader(data)))
		if rw.Code != http.StatusOK {
			t.Fatalf("upload %s: want 200, got %d: %s", name, rw.Code, rw.Body.String())
		}
	}

	wFin := httptest.NewRecorder()
	mux.ServeHTTP(wFin, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/finish", nil))
	if wFin.Code != http.StatusOK {
		t.Fatalf("finish format-4: want 200, got %d: %s", wFin.Code, wFin.Body.String())
	}

	cfg := h.stores.Get("test-store")
	snapDir := filepath.Join(cfg.Path, "host", "nas-big", "2026-06-01T14:00:00Z")
	m, err := chunkfmt.ReadManifest(snapDir)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if m.PathFormat != session.PathFormatSealedStream {
		t.Fatalf("manifest PathFormat = %d, want %d", m.PathFormat, session.PathFormatSealedStream)
	}

	// known-chunks must return digests from BOTH split piece index parts.
	kw := httptest.NewRecorder()
	mux.ServeHTTP(kw, httptest.NewRequest(http.MethodGet, "/api/backup/known-chunks/test-store/host/nas-big", nil))
	if kw.Code != http.StatusOK {
		t.Fatalf("known-chunks: want 200, got %d: %s", kw.Code, kw.Body.String())
	}
	var kresp struct {
		Success bool     `json:"success"`
		Data    []string `json:"data"`
	}
	if err := json.NewDecoder(kw.Body).Decode(&kresp); err != nil {
		t.Fatal(err)
	}
	if len(kresp.Data) != 2 {
		t.Fatalf("known-chunks = %v, want 2 digests", kresp.Data)
	}
}
