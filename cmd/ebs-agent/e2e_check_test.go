// This test runs the real server (including POST /api/checks/... and
// backup.RecordCheck) in the same process. The server is Linux-only and does
// not compile on Windows.

//go:build !windows

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/agents"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	apibackup "github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/checks"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/reader"
)

type checkE2EEnv struct {
	host      string
	port      string
	apiToken  string
	dir       string
	storePath string
	keyFile   string
	ts        string
}

func startCheckE2EServer(t *testing.T, registerChecks bool) checkE2EEnv {
	t.Helper()
	t.Cleanup(func() { bkp.CloseAllChunkIndexes() })
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	dir := t.TempDir()

	service, err := auth.NewService(filepath.Join(dir, "users.json"), filepath.Join(dir, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := service.Store.Create("owner", "", "admin", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	configMgr := cfg.NewTestManager(t.TempDir())
	adminToken, hash, err := cfg.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configMgr.APITokens.Create(cfg.APIToken{Name: "admin", UserID: owner.ID, Role: "admin", Enabled: true, SecretHash: hash}); err != nil {
		t.Fatal(err)
	}
	service.TokenInfoVerifier = func(token string) (string, string, string, bool) {
		return configMgr.VerifyAPITokenInfo(token, time.Now())
	}

	store := ds.TestConfig("main", filepath.Join(dir, "store"))
	store.Owner = owner.ID
	if err := os.MkdirAll(store.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	stores := ds.NewTestManager(store)
	sessions := session.NewSessionManager(stores)
	t.Cleanup(sessions.Close)

	mux := http.NewServeMux()
	agents.NewHandler(configMgr).RegisterRoutes(mux)
	apibackup.NewHandler(sessions, stores).RegisterRoutes(mux)
	reader.NewHandler(stores).RegisterRoutes(mux)
	if registerChecks {
		checks.NewHandler(stores).RegisterRoutes(mux)
	}

	server := httptest.NewUnstartedServer(service.Middleware(mux))
	cert, err := cfg.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*cert}}
	server.StartTLS()
	t.Cleanup(server.Close)

	client := server.Client()
	client.Timeout = 5 * time.Second
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/agents/enroll-tokens", strings.NewReader(`{"name":"test-host"}`))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var minted struct {
		Success bool
		Data    struct{ Token string }
	}
	err = json.NewDecoder(resp.Body).Decode(&minted)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !minted.Success || minted.Data.Token == "" {
		t.Fatalf("mint: %d %+v %v", resp.StatusCode, minted, err)
	}

	u, _ := url.Parse(server.URL)
	host, port, _ := net.SplitHostPort(u.Host)

	var out, errout bytes.Buffer
	tokenPath := filepath.Join(dir, "agent.token")
	if code := run([]string{"enroll", "-server", host, "-port", port, "-id", "test-host", "-fingerprint", tlspin.Fingerprint(cert.Certificate[0]), "-token", minted.Data.Token, "-out", tokenPath}, &out, &errout); code != 0 {
		t.Fatalf("enroll (%d): %s", code, errout.String())
	}
	tokenBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	apiToken := strings.TrimSpace(string(tokenBytes))

	source := filepath.Join(dir, "source")
	if err := os.MkdirAll(filepath.Join(source, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"hello.txt":   "hello recovery check\n",
		"sub/bin.dat": "binary payload 123456",
	} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(data), 0o640); err != nil {
			t.Fatal(err)
		}
	}

	out.Reset()
	errout.Reset()
	if code := run([]string{"backup", "-server", host, "-port", port, "-token", apiToken, "-datastore", "main", "-id", "test-host", source}, &out, &errout); code != 0 {
		t.Fatalf("backup (%d): %s", code, errout.String())
	}

	// Find the snapshot timestamp and write the datastore recovery key to a file.
	snaps, err := os.ReadDir(filepath.Join(store.Path, "host", "test-host"))
	if err != nil || len(snaps) == 0 {
		t.Fatalf("list snapshots: %v (%d)", err, len(snaps))
	}
	mk, err := chunkfmt.LoadMasterKey(store.Path)
	if err != nil {
		t.Fatalf("LoadMasterKey: %v", err)
	}
	keyFile := filepath.Join(dir, "recovery.key")
	if err := os.WriteFile(keyFile, mk[:], 0o600); err != nil {
		t.Fatal(err)
	}

	return checkE2EEnv{
		host:      host,
		port:      port,
		apiToken:  apiToken,
		dir:       dir,
		storePath: store.Path,
		keyFile:   keyFile,
		ts:        snaps[0].Name(),
	}
}

func TestCheckE2EGoodBackupCorruptChunkKeepAndReportFailure(t *testing.T) {
	env := startCheckE2EServer(t, true)
	scratchParent := filepath.Join(env.dir, "scratch")

	// 1. Good backup: exits 0, stores recovery record in .ebs-checks.json,
	// removes scratch folder.
	var out, errout bytes.Buffer
	code := run([]string{
		"check", "-server", env.host, "-port", env.port, "-token", env.apiToken,
		"-datastore", "main", "-id", "test-host", "-keyfile", env.keyFile,
		"-time", env.ts, "-scratch", scratchParent,
	}, &out, &errout)
	if code != 0 {
		t.Fatalf("good check: exit %d, stdout=%q, stderr=%q", code, out.String(), errout.String())
	}
	if !strings.HasPrefix(out.String(), "OK:") || !strings.Contains(out.String(), "2/2 files") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
	entries, err := os.ReadDir(scratchParent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("scratch folder was not cleaned up: %v", entries)
	}

	recs, err := bkp.ListChecks(env.storePath, "host", "test-host")
	if err != nil {
		t.Fatalf("ListChecks: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d stored check records, want 1", len(recs))
	}
	if recs[0].Kind != bkp.CheckKindRecovery || recs[0].Outcome != bkp.CheckOutcomeAllCameBack || recs[0].Reporter != "test-host" {
		t.Fatalf("stored record = %+v", recs[0])
	}
	if recs[0].KeyUsed != "recovery_key" || recs[0].FilesChecked != 2 || recs[0].FilesTotal != 2 {
		t.Fatalf("stored record details = %+v", recs[0])
	}

	// 2. -keep keeps the scratch folder with the restored files.
	keepParent := filepath.Join(env.dir, "keep-scratch")
	out.Reset()
	errout.Reset()
	code = run([]string{
		"check", "-server", env.host, "-port", env.port, "-token", env.apiToken,
		"-datastore", "main", "-id", "test-host", "-keyfile", env.keyFile,
		"-scratch", keepParent, "-keep",
	}, &out, &errout)
	if code != 0 {
		t.Fatalf("-keep check: exit %d, stdout=%q, stderr=%q", code, out.String(), errout.String())
	}
	keptEntries, err := os.ReadDir(keepParent)
	if err != nil || len(keptEntries) != 1 {
		t.Fatalf("expected 1 kept scratch dir, got %v %v", keptEntries, err)
	}
	got, err := os.ReadFile(filepath.Join(keepParent, keptEntries[0].Name(), "source", "hello.txt"))
	if err != nil || string(got) != "hello recovery check\n" {
		t.Fatalf("kept file = %q %v", got, err)
	}

	// 3. Corrupt a chunk on disk: check exits 1, reports failed with path to
	// server, and removes scratch folder.
	chunksDir := filepath.Join(env.storePath, ".chunks")
	var corrupted bool
	_ = filepath.WalkDir(chunksDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || corrupted {
			return nil
		}
		if len(d.Name()) == 64 {
			data, rerr := os.ReadFile(p)
			if rerr == nil && len(data) > 0 {
				data[len(data)-1] ^= 0xff
				if werr := os.WriteFile(p, data, 0o600); werr == nil {
					corrupted = true
				}
			}
		}
		return nil
	})
	if !corrupted {
		t.Fatal("failed to corrupt a chunk on disk")
	}

	failScratch := filepath.Join(env.dir, "fail-scratch")
	out.Reset()
	errout.Reset()
	code = run([]string{
		"check", "-server", env.host, "-port", env.port, "-token", env.apiToken,
		"-datastore", "main", "-id", "test-host", "-keyfile", env.keyFile,
		"-scratch", failScratch,
	}, &out, &errout)
	if code != 1 {
		t.Fatalf("corrupted check: exit %d, want 1 (stdout=%q stderr=%q)", code, out.String(), errout.String())
	}
	if !strings.HasPrefix(out.String(), "FAILED:") || !strings.Contains(out.String(), "source/") {
		t.Fatalf("corrupted check output missing failed path: %q", out.String())
	}
	if rem, err := os.ReadDir(failScratch); err != nil || len(rem) != 0 {
		t.Fatalf("scratch folder not removed after failure: %v %v", rem, err)
	}
	recs, err = bkp.ListChecks(env.storePath, "host", "test-host")
	if err != nil || len(recs) < 3 {
		t.Fatalf("ListChecks after failure: %d %v", len(recs), err)
	}
	if recs[0].Outcome != bkp.CheckOutcomeFailed || len(recs[0].FailedPaths) == 0 {
		t.Fatalf("newest stored record = %+v, want failed with failed_paths", recs[0])
	}
}

func TestCheckE2EReportFailurePrintsResultAndExits3(t *testing.T) {
	// Server without /api/checks/ route registered returns 404 when reporting.
	env := startCheckE2EServer(t, false)
	var out, errout bytes.Buffer
	code := run([]string{
		"check", "-server", env.host, "-port", env.port, "-token", env.apiToken,
		"-datastore", "main", "-id", "test-host", "-keyfile", env.keyFile,
		"-scratch", filepath.Join(env.dir, "scratch"),
	}, &out, &errout)
	if code != 3 {
		t.Fatalf("unreported check: exit %d, want 3 (stdout=%q stderr=%q)", code, out.String(), errout.String())
	}
	if !strings.HasPrefix(out.String(), "PARTIAL:") || !strings.Contains(out.String(), "2/2 files") {
		t.Fatalf("expected printed result on stdout, got %q", out.String())
	}
}
