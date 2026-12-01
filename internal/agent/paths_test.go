package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	apibackup "github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/reader"
)

func TestMain(m *testing.M) {
	code := m.Run()
	bkp.CloseAllChunkIndexes()
	os.Exit(code)
}

// liveServer runs the real backup and reader handlers over plain http and
// points both agent client seams at them.
func liveServer(t *testing.T) (Config, string) {
	t.Helper()
	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("ds", dir))
	sessions := session.NewSessionManager(mgr)
	t.Cleanup(sessions.Close)
	mux := http.NewServeMux()
	apibackup.NewHandler(sessions, mgr).RegisterRoutes(mux)
	reader.NewHandler(mgr).RegisterRoutes(mux)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	}))
	t.Cleanup(srv.Close)

	plain := func(host string, port int, token, pinned string, allowPrivate bool) *client {
		c := newClient(host, port, token, pinned, allowPrivate)
		c.baseURL = strings.TrimRight(srv.URL, "/")
		c.http = srv.Client()
		return c
	}
	savedB, savedR := newBackupClient, newRestoreClient
	t.Cleanup(func() { newBackupClient, newRestoreClient = savedB, savedR })
	newBackupClient, newRestoreClient = plain, plain

	mk, err := chunkfmt.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Host: "test", Datastore: "ds", BackupID: "host1", MasterKey: mk[:]}, dir
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sum(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// AC1 + AC2: same-named files in different folders, and names that look like
// the path separator, all come back where they were.
func TestBackupRestore_KeepsEveryPath(t *testing.T) {
	cfg, _ := liveServer(t)
	src := t.TempDir()
	files := map[string]string{
		"one/config.json":  "first",
		"two/config.json":  "second",
		"one/a__b.txt":     "double underscore",
		"one/__init__.py":  "init",
		"one/foo/bar.txt":  "nested",
		"one/foo__bar.txt": "flat twin",
		"one/100%_done.md": "percent",
		"one/%5F.txt":      "literal escape",
	}
	for rel, body := range files {
		write(t, filepath.Join(src, rel), body)
	}
	cfg.Paths = []string{filepath.Join(src, "one"), filepath.Join(src, "two")}

	if _, err := Backup(cfg, nil); err != nil {
		t.Fatalf("backup: %v", err)
	}
	dest := t.TempDir()
	res, err := Restore(cfg, "", dest, nil)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if res.Files != len(files) {
		t.Fatalf("restored %d files, want %d", res.Files, len(files))
	}
	for rel := range files {
		if got, want := sum(t, filepath.Join(dest, rel)), sum(t, filepath.Join(src, rel)); got != want {
			t.Errorf("%s: checksum differs after restore", rel)
		}
	}
}

// AC3: two single files with one base name stop the run before it uploads.
func TestBackup_RefusesCollidingNames(t *testing.T) {
	cfg, _ := liveServer(t)
	src := t.TempDir()
	write(t, filepath.Join(src, "x", "notes.txt"), "x")
	write(t, filepath.Join(src, "y", "notes.txt"), "y")
	first, second := filepath.Join(src, "x", "notes.txt"), filepath.Join(src, "y", "notes.txt")
	cfg.Paths = []string{first, second}

	_, err := Backup(cfg, nil)
	if err == nil {
		t.Fatal("backup of two files named notes.txt reported success")
	}
	if !strings.Contains(err.Error(), first) || !strings.Contains(err.Error(), second) {
		t.Fatalf("error should name both original files: %v", err)
	}
}

// The server refuses a second index under a name already used in the session.
func TestServer_RefusesSecondIndexOfSameName(t *testing.T) {
	cfg, _ := liveServer(t)
	c := newBackupClient(cfg.Host, 0, "", "", true)
	sid, err := c.CreateSession("ds", "host", "h", "2026-11-29T00:00:00Z", chunkfmt.PathFormatEscaped)
	if err != nil {
		t.Fatal(err)
	}
	idx, _ := encodeDynamicIndex(nil)
	if err := c.UploadFile(sid, "dynamic-index", "a.didx", idx); err != nil {
		t.Fatal(err)
	}
	if err := c.UploadFile(sid, "dynamic-index", "a.didx", idx); err == nil {
		t.Fatal("second upload of a.didx in one session was accepted")
	}
}

// AC4: a manifest with no path_format decodes the old way.
func TestRestore_OldManifestStillDecodesLegacy(t *testing.T) {
	d, chunks := oneChunkDidx(t, []byte("old"))
	s := &restoreServer{
		manifest: &chunkfmt.Manifest{Files: []chunkfmt.ManifestFile{{Filename: "etc__app__a_b.conf.didx"}}},
		didx:     map[string][]byte{"etc__app__a_b.conf.didx": d},
		chunks:   chunks,
	}
	cfg := newRestoreTest(t, s)
	dest := t.TempDir()
	if _, err := Restore(cfg, "ts", dest, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "etc", "app", "a_b.conf")); err != nil {
		t.Fatalf("legacy name not restored to its path: %v", err)
	}
}

// The new escape goes through the same filename and containment checks.
func TestRestore_RejectsBadV2Names(t *testing.T) {
	for _, name := range []string{"a_b.didx", "a%41.didx", "____etc__passwd.didx", "..__x.didx"} {
		d, chunks := oneChunkDidx(t, []byte("x"))
		s := &restoreServer{
			manifest: &chunkfmt.Manifest{PathFormat: chunkfmt.PathFormatEscaped, Files: []chunkfmt.ManifestFile{{Filename: name}}},
			didx:     map[string][]byte{name: d},
			chunks:   chunks,
		}
		cfg := newRestoreTest(t, s)
		dest := t.TempDir()
		if _, err := Restore(cfg, "ts", dest, nil); err == nil {
			t.Errorf("restore accepted %q", name)
		}
	}
}

func TestIndexNameRoundTrip(t *testing.T) {
	for _, rel := range []string{"a/b", "a__b", "__init__.py", "%5F", "%25", "a%b_c/d", "_", "%", "x/_/y"} {
		got, err := decodeIndexName(encodeIndexName(rel))
		if err != nil || got != rel {
			t.Errorf("%q -> %q (%v)", rel, got, err)
		}
	}
	if encodeIndexName("foo/bar.txt") == encodeIndexName("foo__bar.txt") {
		t.Error("foo/bar.txt and foo__bar.txt share an index name")
	}
}

// sinkServer accepts a backup and throws everything away, so a test can watch
// the agent's own memory without the real server's in the same process.
func sinkServer(t *testing.T) Config {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/check-chunks") {
			// Report every chunk missing, so each one is compressed and uploaded.
			var req struct {
				Digests []string `json:"digests"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			missing, _ := json.Marshal(req.Digests)
			io.WriteString(w, `{"success":true,"data":{"missing":`+string(missing)+`}}`)
			return
		}
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/api/backup" {
			io.WriteString(w, `{"success":true,"data":{"id":"s1","path_format":2}}`)
			return
		}
		io.WriteString(w, `{"success":true,"data":{}}`)
	}))
	t.Cleanup(srv.Close)
	saved := newBackupClient
	t.Cleanup(func() { newBackupClient = saved })
	newBackupClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		c := newClient(host, port, token, pinned, allowPrivate)
		c.baseURL = strings.TrimRight(srv.URL, "/")
		c.http = srv.Client()
		return c
	}
	return Config{Host: "test", Datastore: "ds", BackupID: "host1"}
}

// EBS-208: the agent's heap stays within a few chunks however big the file is.
func TestBackup_LargeFileStaysWithinFewChunksOfMemory(t *testing.T) {
	const size = 192 << 20
	const bound = 40 << 20
	cfg := sinkServer(t)
	big := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	block := make([]byte, 1<<20)
	for i := 0; i < size>>20; i++ {
		rng.Read(block)
		if _, err := f.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	cfg.Paths = []string{big}

	// The compressor keeps its own working buffers once used; they are a fixed
	// cost, not something that grows with the file, so warm them up first.
	warm := filepath.Join(t.TempDir(), "warm")
	block = block[:1<<20]
	rng.Read(block)
	if err := os.WriteFile(warm, bytes.Repeat(block, 16), 0o644); err != nil {
		t.Fatal(err)
	}
	warmCfg := cfg
	warmCfg.Paths = []string{warm}
	if _, err := Backup(warmCfg, nil); err != nil {
		t.Fatal(err)
	}

	// Collect eagerly so HeapAlloc tracks what is live, not garbage waiting for
	// the next cycle.
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	res, err := Backup(cfg, nil)
	close(stop)
	<-done
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if res.BytesRead != size {
		t.Fatalf("read %d bytes, want %d", res.BytesRead, int64(size))
	}
	if used := int64(peak.Load()) - int64(base.HeapAlloc); used > bound {
		t.Fatalf("heap grew by %d MiB backing up a %d MiB file (bound %d MiB)", used>>20, size>>20, bound>>20)
	}
}

// A file bigger than one upload batch survives the round trip byte for byte.
func TestBackupRestore_MultiBatchFile(t *testing.T) {
	cfg, _ := liveServer(t)
	big := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(2))
	block := make([]byte, 1<<20)
	for i := 0; i < 20; i++ {
		rng.Read(block)
		f.Write(block)
	}
	f.Close()
	cfg.Paths = []string{big}
	if _, err := Backup(cfg, nil); err != nil {
		t.Fatalf("backup: %v", err)
	}
	dest := t.TempDir()
	if _, err := Restore(cfg, "", dest, nil); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if sum(t, filepath.Join(dest, "disk.img")) != sum(t, big) {
		t.Fatal("restored file differs")
	}
}

// A folder given through a link is backed up and restored under the link's
// name, byte for byte (EBS-214).
func TestBackupRestore_SymlinkedSourceFolder(t *testing.T) {
	cfg, _ := liveServer(t)
	base := t.TempDir()
	real := filepath.Join(base, "private", "etc")
	write(t, filepath.Join(real, "hosts"), "127.0.0.1 localhost\n")
	write(t, filepath.Join(real, "ssh", "ssh_config"), "Host *\n")
	link := filepath.Join(base, "etc")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks not available:", err)
	}
	cfg.Paths = []string{link}

	if _, err := Backup(cfg, nil); err != nil {
		t.Fatalf("backup: %v", err)
	}
	dest := t.TempDir()
	res, err := Restore(cfg, "", dest, nil)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if res.Files != 2 {
		t.Fatalf("restored %d files, want 2", res.Files)
	}
	for _, rel := range []string{"etc/hosts", "etc/ssh/ssh_config"} {
		if sum(t, filepath.Join(dest, rel)) != sum(t, filepath.Join(base, "private", rel)) {
			t.Errorf("%s: checksum differs after restore", rel)
		}
	}
}

// A backup that finds no files fails instead of reporting success (EBS-214).
func TestBackup_NothingToBackUpFails(t *testing.T) {
	cfg, _ := liveServer(t)
	cfg.Paths = []string{t.TempDir()}
	_, err := Backup(cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "nothing to back up") {
		t.Fatalf("empty source: want a 'nothing to back up' error, got %v", err)
	}
}
