package datastore

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func TestDatastores_Content_SealedBackupReportsSealedAndNoFiles(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "sealedstore")
	snapDir := filepath.Join(storePath, "host", "vault", "2026-12-06T09:00:00Z")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, []chunkfmt.DynamicEntry{{EndOffset: 8192}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, chunkfmt.SealIndexFile), didxBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "seal.blob"), []byte(`{"format":"ebs-sealed-v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "seal-archive-0001.blob"), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	bt := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	m, err := chunkfmt.BuildManifest(snapDir, "host", "vault", bt, 1)
	if err != nil {
		t.Fatal(err)
	}
	m.PathFormat = 3
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(snapDir, "index.json"), bt, bt); err != nil {
		t.Fatal(err)
	}

	_, mux := setupWithStore(t, "sealedstore", storePath)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/datastores/sealedstore/content", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), chunkfmt.SealIndexFile) || strings.Contains(rec.Body.String(), chunkfmt.SealHeaderFile) || strings.Contains(rec.Body.String(), "seal-archive-") {
		t.Fatalf("content response leaked sealed internal files: %s", rec.Body.String())
	}
	resp := decode(t, rec)
	var groups []ds.BackupGroup
	if err := json.Unmarshal(resp.Data, &groups); err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(groups))
	}
	if !groups[0].Sealed || groups[0].Size != 8192 || !groups[0].LastBackup.Equal(bt) {
		t.Fatalf("unexpected sealed group: %+v", groups[0])
	}
}
