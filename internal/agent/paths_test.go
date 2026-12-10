package agent

import (
	"bytes"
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

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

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
