package agent

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// restoreServer is a minimal in-memory EBS reader the real agent.Restore can
// drive: it serves one manifest, the .didx index for each manifest file, and
// the chunks those indexes reference. A test controls the manifest filenames
// (the attack surface) and whether the manifest is signed/tampered.
type restoreServer struct {
	manifest *chunkfmt.Manifest
	didx     map[string][]byte // manifest filename -> .didx bytes
	chunks   map[string][]byte // hex digest -> chunk bytes
}

func (s *restoreServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/api/reader/")
		parts := strings.Split(p, "/")

		// /api/reader/{ds}/chunk/{digest}
		if len(parts) == 3 && parts[1] == "chunk" {
			if c, ok := s.chunks[parts[2]]; ok {
				w.Write(c)
				return
			}
			http.Error(w, "no chunk", http.StatusNotFound)
			return
		}

		// /api/reader/{ds}/{type}/{id}/{ts} -> manifest (JSON envelope)
		if len(parts) == 4 {
			body, _ := json.Marshal(struct {
				Success bool               `json:"success"`
				Data    *chunkfmt.Manifest `json:"data"`
			}{Success: true, Data: s.manifest})
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
			return
		}

		// /api/reader/{ds}/{type}/{id}/{ts}/{filename} -> raw .didx
		if len(parts) == 5 {
			name, _ := url.PathUnescape(parts[4])
			if d, ok := s.didx[name]; ok {
				w.Write(d)
				return
			}
			http.Error(w, "no file", http.StatusNotFound)
			return
		}

		http.Error(w, "unhandled "+r.URL.Path, http.StatusNotFound)
	})
}

// newRestoreTest spins up the in-memory server, points the real Restore client
// at it (no TLS pinning), and returns a Config plus a cleanup. It mutates the
// package newRestoreClient seam and restores it on cleanup.
func newRestoreTest(t *testing.T, s *restoreServer) Config {
	t.Helper()
	srv := httptest.NewServer(s.handler())
	t.Cleanup(srv.Close)

	saved := newRestoreClient
	t.Cleanup(func() { newRestoreClient = saved })
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		c := newClient(host, port, token, pinned, allowPrivate)
		c.baseURL = strings.TrimRight(srv.URL, "/") // plain http test server
		c.http = srv.Client()
		return c
	}

	return Config{Host: "test", Port: 0, Datastore: "ds", BackupID: "host1"}
}

// oneChunkDidx builds a .didx whose single entry points at the given chunk
// bytes, plus the chunk map the server should serve.
func oneChunkDidx(t *testing.T, payload []byte) (didx []byte, chunks map[string][]byte) {
	t.Helper()
	dig := sha256.Sum256(payload)
	entries := []chunkfmt.DynamicEntry{{EndOffset: uint64(len(payload)), Digest: dig}}
	b, err := encodeDynamicIndex(entries)
	if err != nil {
		t.Fatal(err)
	}
	return b, map[string][]byte{
		// digest is rendered "%x" by Restore
		hexDigest(dig): payload,
	}
}

func hexDigest(d [32]byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range d {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0xf]
	}
	return string(out)
}

// assertNoFile proves the named escape artifact was NOT written.
func assertNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("path escape: planted file %q was written", path)
	}
}

// --- EBS-106: restore path containment ----------------------------------

func TestRestore_RejectsTraversalFilename(t *testing.T) {
	// Use a dedicated outside dir as the escape target so the check is precise
	// and immune to residue from other tests. The manifest filename traverses
	// up out of dest and back down into that dir: with the "__"->"/" rewrite,
	// "..__<escapeBase>__PWNED" becomes "../<escapeBase>/PWNED".
	dest := t.TempDir()
	parent := filepath.Dir(dest)
	escapeBase := filepath.Base(t.TempDir()) // a sibling dir under the same parent
	escapeTarget := filepath.Join(parent, escapeBase, "PWNED")

	mfName := "..__" + escapeBase + "__PWNED.didx"
	didx, chunks := oneChunkDidx(t, []byte("owned"))
	s := &restoreServer{
		manifest: &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: mfName}}},
		didx:     map[string][]byte{mfName: didx},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)

	_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err == nil {
		t.Fatal("expected Restore to reject the traversal filename, got nil error")
	}
	if !strings.Contains(err.Error(), "refusing to restore") {
		t.Fatalf("expected a containment refusal, got: %v", err)
	}
	assertNoFile(t, escapeTarget)
}

func TestRestore_RejectsAbsoluteFilename(t *testing.T) {
	// An absolute filename in the manifest, targeting a unique outside dir.
	// filepath.Base() != name and filepath.IsAbs() is true, so the
	// validManifestFilename guard rejects it before any write.
	outside := t.TempDir()
	escapeTarget := filepath.Join(outside, "PWNED-absolute")
	abs := escapeTarget + ".didx"
	if runtime.GOOS == "windows" {
		abs = filepath.VolumeName(outside) + `\` + escapeTarget + ".didx"
	}
	didx, chunks := oneChunkDidx(t, []byte("owned"))
	s := &restoreServer{
		manifest: &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: abs}}},
		didx:     map[string][]byte{abs: didx},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)
	dest := t.TempDir()

	_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err == nil {
		t.Fatal("expected Restore to reject the absolute filename, got nil error")
	}
	assertNoFile(t, escapeTarget)
}

func TestRestore_RejectsSymlinkedParentEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows")
	}
	// Pre-plant a symlink inside dest that points outside dest, then have the
	// manifest write through it: "evil__PWNED-symlink" -> "evil/PWNED-symlink",
	// where dest/evil is a symlink to an outside dir. The symlink-parent check
	// must refuse this even though the lexical path looks contained.
	dest := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dest, "evil")); err != nil {
		t.Fatal(err)
	}
	mfName := "evil__PWNED-symlink.didx"
	didx, chunks := oneChunkDidx(t, []byte("owned"))
	s := &restoreServer{
		manifest: &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: mfName}}},
		didx:     map[string][]byte{mfName: didx},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)

	_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err == nil {
		t.Fatal("expected Restore to reject the symlinked-parent escape, got nil error")
	}
	if _, statErr := os.Stat(filepath.Join(outside, "PWNED-symlink")); statErr == nil {
		t.Fatalf("path escape: file written into %q through the symlink", outside)
	}
}

func TestRestore_AllowsSafeFilename(t *testing.T) {
	// Positive control: a normal nested filename restores fine and lands inside
	// dest. Proves the containment guard doesn't reject legitimate restores.
	mfName := "etc__myapp__config.didx" // -> etc/myapp/config
	payload := []byte("legit-content")
	didx, chunks := oneChunkDidx(t, payload)
	s := &restoreServer{
		manifest: &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: mfName}}},
		didx:     map[string][]byte{mfName: didx},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)
	dest := t.TempDir()

	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err != nil {
		t.Fatalf("safe restore failed: %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("want 1 file restored, got %d", res.Files)
	}
	got, err := os.ReadFile(filepath.Join(dest, "etc", "myapp", "config"))
	if err != nil {
		t.Fatalf("restored file missing: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("content mismatch: %q", got)
	}
}

// --- EBS-106: manifest signature verification ----------------------------

func signedManifest(t *testing.T, m *chunkfmt.Manifest) (key []byte) {
	t.Helper()
	mk, err := chunkfmt.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 32)
	copy(out, mk[:])
	return out
}

func TestRestore_RejectsUnsignedManifestWhenKeySet(t *testing.T) {
	mfName := "etc__config.didx"
	didx, chunks := oneChunkDidx(t, []byte("x"))
	m := &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: mfName}}}
	// No signature on the manifest, but the caller supplies a key -> must refuse.
	mk, _ := chunkfmt.GenerateMasterKey()
	s := &restoreServer{
		manifest: m,
		didx:     map[string][]byte{mfName: didx},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = append([]byte(nil), mk[:]...)
	dest := t.TempDir()

	_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected unsigned-manifest rejection, got: %v", err)
	}
}

func TestRestore_RejectsTamperedManifest(t *testing.T) {
	mfName := "etc__config.didx"
	didx, chunks := oneChunkDidx(t, []byte("x"))
	m := &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: mfName}}}
	key := signedManifest(t, m)
	// Tamper after signing: flip a filename. Signature no longer matches.
	m.Files[0].Filename = "etc__tampered.didx"
	s := &restoreServer{
		manifest: m,
		didx:     map[string][]byte{"etc__tampered.didx": didx},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = key
	dest := t.TempDir()

	_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected tampered-manifest rejection, got: %v", err)
	}
}

func TestRestore_AcceptsSignedManifest(t *testing.T) {
	// Positive control: a correctly signed manifest verifies and restores.
	mfName := "etc__config.didx"
	payload := []byte("signed-and-safe")
	didx, chunks := oneChunkDidx(t, payload)
	sum := sha256.Sum256(didx)
	m := &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: mfName, CSum: hexDigest(sum)}}}
	key := signedManifest(t, m)
	s := &restoreServer{
		manifest: m,
		didx:     map[string][]byte{mfName: didx},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = key
	dest := t.TempDir()

	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err != nil {
		t.Fatalf("signed restore failed: %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("want 1 file, got %d", res.Files)
	}
	got, _ := os.ReadFile(filepath.Join(dest, "etc", "config"))
	if string(got) != string(payload) {
		t.Fatalf("content mismatch: %q", got)
	}
}
