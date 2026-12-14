package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// checkTestServer wraps restoreServer and adds snapshot listing, raw index.json
// download, and POST /api/checks/... capture for unit-testing agent.Check.
type checkTestServer struct {
	rs           *restoreServer
	ts           string
	rawManifest  []byte
	reportStatus int

	mu      sync.Mutex
	reports []CheckReport
	paths   []string
}

func newCheckTestServer(t *testing.T, rs *restoreServer, ts string) (*checkTestServer, Config) {
	t.Helper()
	raw, err := json.MarshalIndent(rs.manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cs := &checkTestServer{
		rs:           rs,
		ts:           ts,
		rawManifest:  raw,
		reportStatus: http.StatusOK,
	}
	srv := httptest.NewServer(cs.handler())
	t.Cleanup(srv.Close)

	saved := newRestoreClient
	t.Cleanup(func() { newRestoreClient = saved })
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		c := newClient(host, port, token, pinned, allowPrivate)
		c.baseURL = strings.TrimRight(srv.URL, "/")
		c.http = srv.Client()
		return c
	}
	return cs, Config{Host: "test", Port: 0, Datastore: "ds", BackupID: "host1"}
}

func (c *checkTestServer) handler() http.Handler {
	inner := c.rs.handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/checks/") && r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			var rep CheckReport
			_ = json.Unmarshal(b, &rep)
			c.mu.Lock()
			c.reports = append(c.reports, rep)
			c.paths = append(c.paths, r.URL.Path)
			c.mu.Unlock()
			if c.reportStatus != http.StatusOK {
				http.Error(w, "report failed", c.reportStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/reader/") {
			p := strings.TrimPrefix(r.URL.Path, "/api/reader/")
			parts := strings.Split(p, "/")
			if len(parts) == 3 && parts[1] != "chunk" {
				// Snapshot list: /api/reader/{ds}/{type}/{id}
				body, _ := json.Marshal(map[string]any{
					"success": true,
					"data":    []map[string]string{{"timestamp": c.ts}},
				})
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
				return
			}
			if len(parts) == 5 && parts[4] == "index.json" {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(c.rawManifest)
				return
			}
		}
		inner.ServeHTTP(w, r)
	})
}

func (c *checkTestServer) manifestSHA256() string {
	sum := sha256.Sum256(c.rawManifest)
	return hex.EncodeToString(sum[:])
}

// simpleCheckBackup is a backup as this machine's own agent would make it, so
// a check of it on the same machine brings everything back. A Windows agent
// records no Unix permission bits; a backup carrying them is one made
// elsewhere, and restoring it on Windows rightly reports them left off.
func simpleCheckBackup() metaBackup {
	mode := func(m uint32) *uint32 {
		if runtime.GOOS == "windows" {
			return nil
		}
		return u32(m)
	}
	return metaBackup{
		files: map[string]string{
			"app/hello.txt":   "hello world\n",
			"app/sub/bin.dat": "0123456789abcdef",
		},
		meta: []metaEntry{
			{Path: "app", Kind: kindDir, Mode: mode(0o755)},
			{Path: "app/sub", Kind: kindDir, Mode: mode(0o755)},
			{Path: "app/empty", Kind: kindDir, Mode: mode(0o700)},
			{Path: "app/hello.txt", Kind: kindFile, Mode: mode(0o644)},
			{Path: "app/sub/bin.dat", Kind: kindFile, Mode: mode(0o600)},
		},
	}
}

func TestCheckGoodBackupReportsAllCameBackAndRemovesScratch(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T10:00:00Z")
	cfg.MasterKey = key

	scratchParent := t.TempDir()
	res, err := Check(cfg, CheckOptions{Scratch: scratchParent}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Outcome != DryRunAllCameBack {
		t.Fatalf("outcome = %q, want all_came_back (summary=%q, failed=%v)", res.Outcome, res.Summary, res.FailedPaths)
	}
	if res.FilesChecked != 2 || res.FilesTotal != 2 {
		t.Fatalf("files = %d/%d, want 2/2", res.FilesChecked, res.FilesTotal)
	}
	wantBytes := int64(len("hello world\n") + len("0123456789abcdef"))
	if res.BytesChecked != wantBytes {
		t.Fatalf("bytes = %d, want %d", res.BytesChecked, wantBytes)
	}
	if res.ReportErr != nil {
		t.Fatalf("ReportErr = %v, want nil", res.ReportErr)
	}
	if res.ScratchDir == "" {
		t.Fatal("expected ScratchDir to be populated")
	}
	if _, err := os.Stat(res.ScratchDir); !os.IsNotExist(err) {
		t.Fatalf("scratch folder was not removed: %v", err)
	}

	if len(srv.reports) != 1 {
		t.Fatalf("got %d reports, want 1", len(srv.reports))
	}
	rep := srv.reports[0]
	if rep.Kind != "recovery" || rep.Outcome != DryRunAllCameBack || rep.ManifestSHA256 != srv.manifestSHA256() {
		t.Fatalf("report = %+v (want hash %s)", rep, srv.manifestSHA256())
	}
	if rep.KeyUsed != "recovery_key" {
		t.Fatalf("key_used = %q, want recovery_key", rep.KeyUsed)
	}
	if srv.paths[0] != "/api/checks/ds/host/host1/2026-05-10T10:00:00Z" {
		t.Fatalf("report path = %q", srv.paths[0])
	}
}

func TestCheckCorruptedChunkReportsFailedWithPathAndRemovesScratch(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)

	// Corrupt the chunk belonging to app/sub/bin.dat.
	badPayload := []byte("0123456789abcdef")
	badSum := sha256.Sum256(badPayload)
	badDig := hexDigest(badSum)
	rs.chunks[badDig] = []byte("CORRUPTED_BYTES!")

	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T11:00:00Z")
	cfg.MasterKey = key

	scratchParent := t.TempDir()
	res, err := Check(cfg, CheckOptions{Scratch: scratchParent}, nil)
	if err != nil {
		t.Fatalf("Check returned fatal error instead of failed CheckResult: %v", err)
	}
	if res.Outcome != DryRunFailed {
		t.Fatalf("outcome = %q, want failed", res.Outcome)
	}
	if len(res.FailedPaths) == 0 || res.FailedPaths[0] != "app/sub/bin.dat" {
		t.Fatalf("failed_paths = %v, want [app/sub/bin.dat]", res.FailedPaths)
	}
	if _, err := os.Stat(res.ScratchDir); !os.IsNotExist(err) {
		t.Fatalf("scratch folder was not removed after failure: %v", err)
	}
	if len(srv.reports) != 1 || srv.reports[0].Outcome != DryRunFailed {
		t.Fatalf("reports = %+v, want 1 failed report", srv.reports)
	}
	if len(srv.reports[0].FailedPaths) == 0 || srv.reports[0].FailedPaths[0] != "app/sub/bin.dat" {
		t.Fatalf("reported failed_paths = %v, want app/sub/bin.dat", srv.reports[0].FailedPaths)
	}
}

func TestCheckNotEnoughFreeSpaceRefusesBeforeWritingAnything(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	// Lie in Manifest.TotalSize (0 bytes) to prove Check uses validated index
	// sizes, not Manifest.TotalSize.
	rs.manifest.TotalSize = 0
	key := signedManifest(t, rs.manifest)
	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T12:00:00Z")
	cfg.MasterKey = key

	saved := diskFreeBytes
	t.Cleanup(func() { diskFreeBytes = saved })
	// Real backup size is 28 bytes; 28 + 10% = 31 bytes. Offer 29 bytes (< 31).
	diskFreeBytes = func(string) (uint64, error) { return 29, nil }

	scratchParent := filepath.Join(t.TempDir(), "should-not-be-created")
	res, err := Check(cfg, CheckOptions{Scratch: scratchParent}, nil)
	if err == nil {
		t.Fatalf("expected free-space refusal, got result %+v", res)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "free space") {
		t.Fatalf("error = %q, want plain free-space message", err.Error())
	}
	if _, serr := os.Stat(scratchParent); !os.IsNotExist(serr) {
		t.Fatalf("scratch folder was created despite insufficient free space: %v", serr)
	}
	if len(srv.reports) != 0 {
		t.Fatalf("free-space refusal should not send a check report, got %d", len(srv.reports))
	}
}

func TestCheckKeepPreservesScratchFolder(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	_, cfg := newCheckTestServer(t, rs, "2026-05-10T13:00:00Z")
	cfg.MasterKey = key

	scratchParent := t.TempDir()
	res, err := Check(cfg, CheckOptions{Scratch: scratchParent, Keep: true}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !res.Kept || res.ScratchDir == "" {
		t.Fatalf("expected Kept=true and ScratchDir set: %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(res.ScratchDir, "app", "hello.txt"))
	if err != nil || string(got) != "hello world\n" {
		t.Fatalf("kept scratch file = %q %v", got, err)
	}
}

func TestCheckReportFailureStillReturnsResult(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T14:00:00Z")
	cfg.MasterKey = key
	srv.reportStatus = http.StatusInternalServerError

	res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Outcome != DryRunAllCameBack {
		t.Fatalf("outcome = %q, want all_came_back", res.Outcome)
	}
	if res.ReportErr == nil {
		t.Fatal("expected non-nil ReportErr when server returns 500")
	}
}

func TestPlatformDiskFreeBytes(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("unsupported platform")
	}
	free, err := platformDiskFreeBytes(t.TempDir())
	if err != nil {
		t.Fatalf("platformDiskFreeBytes: %v", err)
	}
	if free == 0 {
		t.Fatal("expected > 0 free bytes on temp dir")
	}
}

func TestVerifyRestoredFileAndMetaTypeDetectDamage(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("expected file content")
	sum := sha256.Sum256(payload)
	entries := []chunkfmt.DynamicEntry{{EndOffset: uint64(len(payload)), Digest: sum}}

	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "ok.txt"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "bad.txt"), []byte("tampered file content"), 0o644); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if n, err := verifyRestoredFile(root, "sub/ok.txt", entries); err != nil || n != int64(len(payload)) {
		t.Fatalf("ok.txt: n=%d err=%v", n, err)
	}
	if _, err := verifyRestoredFile(root, "sub/bad.txt", entries); err == nil {
		t.Fatal("expected checksum mismatch for bad.txt")
	}
	if err := verifyRestoredMetaType(root, metaEntry{Path: "sub", Kind: kindDir}); err != nil {
		t.Fatalf("sub dir: %v", err)
	}
	if err := verifyRestoredMetaType(root, metaEntry{Path: "sub/ok.txt", Kind: kindDir}); err == nil {
		t.Fatal("expected type mismatch when regular file recorded as dir")
	}
	if err := verifyRestoredMetaType(root, metaEntry{Path: "sub/missing", Kind: kindDir}); err == nil {
		t.Fatal("expected error for missing metadata folder")
	}
}

// Keep unused import check happy if chunkfmt is referenced via helpers.
var _ = chunkfmt.PathFormatEscaped
