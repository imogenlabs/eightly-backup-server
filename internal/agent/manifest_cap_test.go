package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A normal (unsealed) backup lists one entry per file, so a large backup's
// file list is far bigger than a sealed one's. The agent must still read it:
// 120,000 files is about 18 MiB of JSON.
func TestClientGetManifest_AcceptsLargeUnsealedFileList(t *testing.T) {
	const files = 120_000
	m := chunkfmt.Manifest{BackupType: "host", BackupID: "vault"}
	for i := 0; i < files; i++ {
		m.Files = append(m.Files, chunkfmt.ManifestFile{
			Filename: fmt.Sprintf("photos/2024/family/IMG_%08d.jpg.didx", i),
			Size:     4823112,
			CSum:     strings.Repeat("a", 64),
		})
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) <= 16<<20 {
		t.Fatalf("fixture is %d bytes, want more than 16 MiB", len(data))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":`))
		_, _ = w.Write(data)
		_, _ = w.Write([]byte(`}`))
	}))
	defer srv.Close()

	c := &client{baseURL: srv.URL, http: srv.Client()}
	got, err := c.GetManifest("main", "host", "vault", "2026-06-01T10:00:00Z")
	if err != nil {
		t.Fatalf("GetManifest refused a %d-byte file list: %v", len(data), err)
	}
	if len(got.Files) != files {
		t.Fatalf("got %d files, want %d", len(got.Files), files)
	}
}
