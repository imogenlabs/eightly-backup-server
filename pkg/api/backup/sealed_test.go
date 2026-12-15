package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
)

func createSealedSession(t *testing.T, mux http.Handler, backupID, backupTime string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"store":       "test-store",
		"backup_type": "host",
		"backup_id":   backupID,
		"backup_time": backupTime,
		"path_format": session.PathFormatSealed,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(body))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create sealed session: want 200, got %d: %s", w.Code, w.Body.String())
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
	if !resp.Success || resp.Data.ID == "" {
		t.Fatalf("unexpected create response: %+v", resp)
	}
	if resp.Data.PathFormat != session.PathFormatSealed {
		t.Fatalf("echoed path_format = %d, want %d", resp.Data.PathFormat, session.PathFormatSealed)
	}
	return resp.Data.ID
}

func makeSealedDidx(t *testing.T, pieces [][]byte) ([]byte, []string) {
	t.Helper()
	var entries []chunkfmt.DynamicEntry
	var digests []string
	var off uint64
	for _, p := range pieces {
		sum := sha256.Sum256(p)
		off += uint64(len(p))
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: off, Digest: sum})
		digests = append(digests, hex.EncodeToString(sum[:]))
	}
	var buf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&buf, entries); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), digests
}

func TestSealedSession_RejectsUnsupportedPathFormats(t *testing.T) {
	_, mux := setup(t)
	for _, pf := range []int{-1, 1, 5, 99} {
		body, _ := json.Marshal(map[string]any{
			"store":       "test-store",
			"backup_type": "host",
			"backup_id":   "box",
			"backup_time": "2026-06-01T10:00:00Z",
			"path_format": pf,
		})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("path_format=%d: want 400, got %d: %s", pf, w.Code, w.Body.String())
		}
	}

	// Both format 3 (legacy sealed) and format 4 (streaming sealed) are accepted.
	for _, tc := range []struct {
		pf int
		ts string
	}{
		{session.PathFormatSealed, "2026-06-01T10:01:00Z"},
		{session.PathFormatSealedStream, "2026-06-01T10:02:00Z"},
	} {
		body, _ := json.Marshal(map[string]any{
			"store":       "test-store",
			"backup_type": "host",
			"backup_id":   "box",
			"backup_time": tc.ts,
			"path_format": tc.pf,
		})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Errorf("path_format=%d: want 200, got %d: %s", tc.pf, w.Code, w.Body.String())
			continue
		}
		var resp struct {
			Success bool `json:"success"`
			Data    struct {
				PathFormat int `json:"path_format"`
			} `json:"data"`
		}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Errorf("path_format=%d: decode response: %v", tc.pf, err)
			continue
		}
		if !resp.Success || resp.Data.PathFormat != tc.pf {
			t.Errorf("path_format=%d: got %+v", tc.pf, resp)
		}
	}
}

func TestSealedSession_UploadAllowlistAndCaps(t *testing.T) {
	_, mux := setup(t)
	sid := createSealedSession(t, mux, "vault", "2026-06-01T10:00:00Z")

	// Reject arbitrary blob, didx, and any fidx names with 400 and never echo the
	// caller's filename back in the response.
	rejected := []struct {
		action string
		name   string
	}{
		{"blob", "ebs-meta-0001.blob"},
		{"blob", "taxes-2026.blob"},
		{"blob", "seal-archive-0000.blob"},
		{"blob", "seal-archive-1.blob"},
		{"blob", "SEAL.BLOB"},
		{"dynamic-index", "taxes__2026.txt.didx"},
		{"dynamic-index", `seal\pieces.DIDX`},
		{"dynamic-index", `SEAL\pieces.didx`},
		{"dynamic-index", `seal\pieces.fidx`},
		{"dynamic-index", "seal/pieces.didx"},
		{"fixed-index", "disk0.fidx"},
		{"fixed-index", `seal\pieces.fidx`},
	}
	for _, tc := range rejected {
		u := "/api/backup/" + sid + "/" + tc.action + "?filename=" + url.QueryEscape(tc.name)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, u, bytes.NewReader([]byte("x"))))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s %q: want 400, got %d: %s", tc.action, tc.name, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "taxes") || strings.Contains(w.Body.String(), tc.name) {
			t.Errorf("%s %q: response leaked rejected filename: %s", tc.action, tc.name, w.Body.String())
		}
	}

	// Archive part numbers above the old 1000 cap are now allowed.
	for _, name := range []string{"seal-archive-1001.blob", "seal-archive-10000.blob"} {
		u := "/api/backup/" + sid + "/blob?filename=" + url.QueryEscape(name)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, u, bytes.NewReader([]byte("x"))))
		if w.Code != http.StatusOK {
			t.Errorf("blob %q: want 200, got %d: %s", name, w.Code, w.Body.String())
		}
	}

	// seal.blob > 64 KiB must be rejected with 413.
	oversize := bytes.Repeat([]byte("a"), session.MaxSealedHeaderBytes+1)
	wOver := httptest.NewRecorder()
	mux.ServeHTTP(wOver, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/blob?filename=seal.blob", bytes.NewReader(oversize)))
	if wOver.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize seal.blob: want 413, got %d: %s", wOver.Code, wOver.Body.String())
	}

	// Exact 64 KiB seal.blob succeeds after the rejected oversize attempt.
	atLimit := bytes.Repeat([]byte("b"), session.MaxSealedHeaderBytes)
	wOK := httptest.NewRecorder()
	mux.ServeHTTP(wOK, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/blob?filename=seal.blob", bytes.NewReader(atLimit)))
	if wOK.Code != http.StatusOK {
		t.Fatalf("64 KiB seal.blob: want 200, got %d: %s", wOK.Code, wOK.Body.String())
	}

	// seal\pieces.didx succeeds once and is refused on a second upload.
	didx, _ := makeSealedDidx(t, [][]byte{[]byte("sealed-piece-1")})
	didxURL := "/api/backup/" + sid + "/dynamic-index?filename=" + url.QueryEscape(chunkfmt.SealIndexFile)
	wIdx1 := httptest.NewRecorder()
	mux.ServeHTTP(wIdx1, httptest.NewRequest(http.MethodPost, didxURL, bytes.NewReader(didx)))
	if wIdx1.Code != http.StatusOK {
		t.Fatalf("first %s: want 200, got %d: %s", chunkfmt.SealIndexFile, wIdx1.Code, wIdx1.Body.String())
	}
	wIdx2 := httptest.NewRecorder()
	mux.ServeHTTP(wIdx2, httptest.NewRequest(http.MethodPost, didxURL, bytes.NewReader(didx)))
	if wIdx2.Code != http.StatusConflict {
		t.Fatalf("second %s: want 409, got %d: %s", chunkfmt.SealIndexFile, wIdx2.Code, wIdx2.Body.String())
	}
}

func TestSealedSession_FinishEnforcesCompletenessAndEndToEndUpload(t *testing.T) {
	h, mux := setup(t)
	sid := createSealedSession(t, mux, "vault", "2026-06-01T11:00:00Z")

	// Finish with nothing uploaded -> 400.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/finish", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty sealed finish: want 400, got %d: %s", w.Code, w.Body.String())
	}

	// Upload sealed piece in plain mode.
	piece1 := []byte("sealed-piece-one-opaque-ciphertext")
	piece2 := []byte("sealed-piece-two-opaque-ciphertext")
	didx, digests := makeSealedDidx(t, [][]byte{piece1, piece2})
	for i, p := range [][]byte{piece1, piece2} {
		if rw := uploadChunk(t, mux, sid, digests[i], "plain", p); rw.Code != http.StatusOK {
			t.Fatalf("chunk %d: want 200, got %d: %s", i, rw.Code, rw.Body.String())
		}
	}

	// Upload seal.blob and seal-archive-0001.blob, still missing seal\pieces.didx -> 400.
	for name, body := range map[string][]byte{
		session.SealedHeaderFile: makeValidSealHeaderForAPI(t, 3),
		"seal-archive-0001.blob": []byte("sealed-archive-part-1"),
	} {
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/blob?filename="+url.QueryEscape(name), bytes.NewReader(body)))
		if rw.Code != http.StatusOK {
			t.Fatalf("upload %s: want 200, got %d: %s", name, rw.Code, rw.Body.String())
		}
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/finish", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("finish without %s: want 400, got %d: %s", chunkfmt.SealIndexFile, w.Code, w.Body.String())
	}

	// Upload part 0003 (leaving gap at 0002) and seal\pieces.didx -> Finish must still fail 400.
	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/blob?filename=seal-archive-0003.blob", bytes.NewReader([]byte("part-3"))))
	if rw.Code != http.StatusOK {
		t.Fatalf("upload part 3: want 200, got %d", rw.Code)
	}
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/dynamic-index?filename="+url.QueryEscape(chunkfmt.SealIndexFile), bytes.NewReader(didx)))
	if rw.Code != http.StatusOK {
		t.Fatalf("upload %s: want 200, got %d: %s", chunkfmt.SealIndexFile, rw.Code, rw.Body.String())
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/finish", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("finish with archive gap: want 400, got %d: %s", w.Code, w.Body.String())
	}

	// Fill the gap (0002) and Finish -> 200, manifest carries path_format=3 and seal\pieces.didx.
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/blob?filename=seal-archive-0002.blob", bytes.NewReader([]byte("part-2"))))
	if rw.Code != http.StatusOK {
		t.Fatalf("upload part 2: want 200, got %d", rw.Code)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/finish", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("complete sealed finish: want 200, got %d: %s", w.Code, w.Body.String())
	}

	cfg := h.stores.Get("test-store")
	snapDir := filepath.Join(cfg.Path, "host", "vault", "2026-06-01T11:00:00Z")
	if _, err := os.Stat(filepath.Join(snapDir, chunkfmt.SealIndexFile)); err != nil {
		t.Fatalf("%s missing on disk: %v", chunkfmt.SealIndexFile, err)
	}
	m, err := chunkfmt.ReadManifest(snapDir)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if m.PathFormat != session.PathFormatSealed {
		t.Fatalf("manifest PathFormat = %d, want %d", m.PathFormat, session.PathFormatSealed)
	}
	foundIndex := false
	for _, f := range m.Files {
		if f.Filename == chunkfmt.SealIndexFile {
			foundIndex = true
		}
	}
	if !foundIndex {
		t.Fatalf("manifest missing %s: %+v", chunkfmt.SealIndexFile, m.Files)
	}

	// known-chunks reads seal\pieces.didx cleanly and returns both sealed piece digests.
	kw := httptest.NewRecorder()
	mux.ServeHTTP(kw, httptest.NewRequest(http.MethodGet, "/api/backup/known-chunks/test-store/host/vault", nil))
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
		t.Fatalf("known-chunks count = %d, want 2: %v", len(kresp.Data), kresp.Data)
	}
}

func makeValidSealHeaderForAPI(t *testing.T, archiveParts int) []byte {
	t.Helper()
	var k chunkfmt.SealKey
	k[0] = 9
	pub, _ := k.CheckKeyPair()
	b, err := json.Marshal(chunkfmt.SealHeader{
		Format:         "ebs-sealed-v1",
		KDF:            "pbkdf2-sha256",
		Iterations:     600_000,
		Salt:           bytes.Repeat([]byte{0x33}, 32),
		ArchiveSalt:    bytes.Repeat([]byte{0x44}, 32),
		CheckPublicKey: pub,
		ArchiveParts:   archiveParts,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealedSession_RejectsUnparseableBackupTime(t *testing.T) {
	_, mux := setup(t)
	for _, badTime := range []string{"", "not-a-time", "2026-06-01", "2026/06/01 10:00:00"} {
		body, _ := json.Marshal(map[string]any{
			"store":       "test-store",
			"backup_type": "host",
			"backup_id":   "vault",
			"backup_time": badTime,
			"path_format": chunkfmt.PathFormatSealed,
		})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("backup_time=%q: want 400, got %d: %s", badTime, w.Code, w.Body.String())
		}
	}
}

func TestSealedSession_FinishRejectsHeaderArchivePartsMismatch(t *testing.T) {
	_, mux := setup(t)
	sid := createSealedSession(t, mux, "vault", "2026-06-01T12:00:00Z")
	didx, _ := makeSealedDidx(t, [][]byte{[]byte("sealed-piece")})

	for name, body := range map[string][]byte{
		chunkfmt.SealHeaderFile:  makeValidSealHeaderForAPI(t, 2),
		"seal-archive-0001.blob": []byte("part-1"),
	} {
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/blob?filename="+url.QueryEscape(name), bytes.NewReader(body)))
		if rw.Code != http.StatusOK {
			t.Fatalf("upload %s: want 200, got %d: %s", name, rw.Code, rw.Body.String())
		}
	}
	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/dynamic-index?filename="+url.QueryEscape(session.SealedIndexFile), bytes.NewReader(didx)))
	if rw.Code != http.StatusOK {
		t.Fatalf("upload didx: want 200, got %d: %s", rw.Code, rw.Body.String())
	}

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/backup/"+sid+"/finish", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("finish with mismatched archive_parts: want 400, got %d: %s", w.Code, w.Body.String())
	}
}
