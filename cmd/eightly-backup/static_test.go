package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildStaticTree lays down a minimal SPA tree: index.html, an /assets/ dir with
// a chunk-like file, and a /.well-known/security.txt. Returns the root.
func buildStaticTree(t *testing.T) http.Dir {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(root, "index.html"), []byte("<!doctype html><title>EBS</title>"), 0644))
	must(os.MkdirAll(filepath.Join(root, "assets"), 0755))
	must(os.WriteFile(filepath.Join(root, "assets", "app-DEADBEEF.js"), []byte("console.log(1)"), 0644))
	must(os.MkdirAll(filepath.Join(root, ".well-known"), 0755))
	must(os.WriteFile(filepath.Join(root, ".well-known", "security.txt"), []byte("Contact: mailto:security@eight.ly\n"), 0644))
	return http.Dir(root)
}

func serve(h http.HandlerFunc, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// ENT-2: directory paths must NOT return an HTML directory index (no leaked
// filenames). They fall back to the SPA index instead, while real files still
// serve — including /.well-known/security.txt.
func TestStaticHandler_NoDirectoryListing(t *testing.T) {
	h := staticHandler(buildStaticTree(t))

	// A directory request must NOT leak the filenames it contains.
	for _, dirPath := range []string{"/assets/", "/assets", "/.well-known/", "/.well-known"} {
		rec := serve(h, dirPath)
		body := rec.Body.String()
		if strings.Contains(body, "app-DEADBEEF.js") || strings.Contains(body, "security.txt") {
			t.Errorf("%s leaked a directory listing: %q", dirPath, body)
		}
		// SPA fallback: should serve the index, not a 200 listing or a redirect.
		if !strings.Contains(body, "<!doctype html>") {
			t.Errorf("%s should fall back to the SPA index, got: %q", dirPath, body)
		}
	}

	// A real file inside a static dir must STILL serve.
	recSec := serve(h, "/.well-known/security.txt")
	if recSec.Code != http.StatusOK {
		t.Fatalf("/.well-known/security.txt must serve, got %d", recSec.Code)
	}
	if !strings.Contains(recSec.Body.String(), "security@eight.ly") {
		t.Fatalf("security.txt content not served, got: %q", recSec.Body.String())
	}

	recAsset := serve(h, "/assets/app-DEADBEEF.js")
	if recAsset.Code != http.StatusOK || !strings.Contains(recAsset.Body.String(), "console.log") {
		t.Fatalf("real asset must serve, got %d body=%q", recAsset.Code, recAsset.Body.String())
	}
}
