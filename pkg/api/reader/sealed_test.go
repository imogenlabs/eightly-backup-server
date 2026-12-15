package reader

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
)

func makeSealedReaderSnapshot(t *testing.T, dir string) string {
	t.Helper()
	const ts = "2026-12-06T10:00:00Z"
	snapDir := filepath.Join(dir, "host", "vault", ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, []chunkfmt.DynamicEntry{{EndOffset: 1024}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, session.SealedHeaderFile), []byte(`{"format":"ebs-sealed-v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "seal-archive-0001.blob"), []byte("sealed-archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, session.SealedIndexFile), didxBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	mk, err := chunkfmt.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	bt, _ := time.Parse(time.RFC3339, ts)
	m, err := chunkfmt.BuildManifest(snapDir, "host", "vault", bt, 1)
	if err != nil {
		t.Fatal(err)
	}
	m.PathFormat = session.PathFormatSealed
	m.Encrypted = true
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	return ts
}

func TestReader_SealedBackupServesTransportFilesAndRefusesInnerFiles(t *testing.T) {
	mux, dir := setup(t)
	ts := makeSealedReaderSnapshot(t, dir)
	base := "/api/reader/mystore/host/vault/" + ts

	// Manifest endpoint returns the signed manifest with path_format=3.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("manifest: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Success bool              `json:"success"`
		Data    chunkfmt.Manifest `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if !env.Success || env.Data.PathFormat != session.PathFormatSealed {
		t.Fatalf("manifest PathFormat = %d, want %d", env.Data.PathFormat, session.PathFormatSealed)
	}

	// Sealed transport files (including seal\pieces.didx and raw index.json for
	// recovery-check manifest hashing) are served so ebs-agent and syncengine
	// can fetch them.
	for _, name := range []string{session.SealedHeaderFile, "seal-archive-0001.blob", session.SealedIndexFile, "index.json"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base+"/"+url.PathEscape(name), nil))
		if w.Code != http.StatusOK {
			t.Fatalf("download %s: want 200, got %d: %s", name, w.Code, w.Body.String())
		}
		if w.Body.Len() == 0 {
			t.Errorf("download %s returned empty body", name)
		}
	}

	// Attempting to download or browse a non-sealed file inside a sealed backup
	// answers a clear 4xx explaining the backup is sealed.
	for _, bad := range []string{"docs__a.txt.didx", "readme.txt", "ebs-meta-0001.blob"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base+"/"+url.PathEscape(bad), nil))
		if w.Code < 400 || w.Code >= 500 {
			t.Fatalf("download %s from sealed backup: want 4xx, got %d: %s", bad, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "this backup is sealed; its files are listed by the agent that made it") {
			t.Errorf("download %s error = %q, want clear sealed message", bad, w.Body.String())
		}
	}
}

func makeUnsealedReaderSnapshot(t *testing.T, dir, ts string, manifestEntries int) {
	t.Helper()
	snapDir := filepath.Join(dir, "host", "plain", ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "data.didx"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := make([]chunkfmt.ManifestFile, 0, manifestEntries)
	for i := 0; i < manifestEntries; i++ {
		files = append(files, chunkfmt.ManifestFile{
			Filename: "file-" + strings.Repeat("a", 20) + "-" + time.Duration(i).String() + ".didx",
			Size:     1234,
			CSum:     strings.Repeat("0", 64),
		})
	}
	m := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "plain",
		BackupTime: time.Unix(1700000000, 0).UTC(),
		Files:      files,
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
}

func TestReader_UnsealedDownloadDoesNotDecodeManifest(t *testing.T) {
	mux, dir := setup(t)
	makeUnsealedReaderSnapshot(t, dir, "2026-12-06T10:00:00Z", 1)
	makeUnsealedReaderSnapshot(t, dir, "2026-12-06T11:00:00Z", 2000)

	smallURL := "/api/reader/mystore/host/plain/2026-12-06T10:00:00Z/data.didx"
	largeURL := "/api/reader/mystore/host/plain/2026-12-06T11:00:00Z/data.didx"

	download := func(u string) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u, nil))
		if w.Code != http.StatusOK || w.Body.String() != "payload" {
			t.Fatalf("GET %s: status=%d body=%q", u, w.Code, w.Body.String())
		}
	}

	// Warm up once before measuring.
	download(smallURL)
	download(largeURL)

	smallAllocs := testing.AllocsPerRun(5, func() { download(smallURL) })
	largeAllocs := testing.AllocsPerRun(5, func() { download(largeURL) })

	if diff := largeAllocs - smallAllocs; diff > 200 {
		t.Fatalf("unsealed download allocations grew with manifest size (small=%.0f, large=%.0f, diff=%.0f): handleDownloadFile appears to decode index.json per file",
			smallAllocs, largeAllocs, diff)
	}
}
