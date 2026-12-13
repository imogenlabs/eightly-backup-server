// This test runs the real server in the same process. The server is built for
// Linux and does not compile for Windows, so the test is left out of the
// Windows build; the other tests of this command still run there.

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

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/agents"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/reader"
)

// outcomeServer starts the real server in this process, enrolls an agent and
// backs up a small tree; it returns what a restore needs.
func outcomeServer(t *testing.T) (host, port, apiToken, dir string) {
	t.Helper()
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	dir = t.TempDir()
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
	service.TokenVerifier = func(token string) (string, string, bool) { return configMgr.VerifyAPIToken(token, time.Now()) }
	store := ds.TestConfig("main", filepath.Join(dir, "store"))
	store.Owner = owner.ID
	if err := os.MkdirAll(store.Path, 0700); err != nil {
		t.Fatal(err)
	}
	stores := ds.NewTestManager(store)
	sessions := session.NewSessionManager(stores)
	t.Cleanup(sessions.Close)
	mux := http.NewServeMux()
	agents.NewHandler(configMgr).RegisterRoutes(mux)
	backup.NewHandler(sessions, stores).RegisterRoutes(mux)
	reader.NewHandler(stores).RegisterRoutes(mux)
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
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/api/agents/enroll-tokens", strings.NewReader(`{"name":"test-host"}`))
	request.Header.Set("Authorization", "Bearer "+adminToken)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var minted struct {
		Success bool
		Data    struct{ Token string }
	}
	err = json.NewDecoder(response.Body).Decode(&minted)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || !minted.Success || minted.Data.Token == "" {
		t.Fatalf("mint: %d %+v %v", response.StatusCode, minted, err)
	}
	u, _ := url.Parse(server.URL)
	host, port, _ = net.SplitHostPort(u.Host)
	var out, errout bytes.Buffer
	tokenPath := filepath.Join(dir, "agent.token")
	if code := run([]string{"enroll", "-server", host, "-port", port, "-fingerprint", tlspin.Fingerprint(cert.Certificate[0]), "-token", minted.Data.Token, "-out", tokenPath}, &out, &errout); code != 0 {
		t.Fatalf("enroll (%d): %s", code, errout.String())
	}
	tokenBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	apiToken = strings.TrimSpace(string(tokenBytes))
	source := filepath.Join(dir, "source")
	if err := os.MkdirAll(filepath.Join(source, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"a.txt": "a", "sub/b.txt": "b"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(data), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	errout.Reset()
	if code := run([]string{"backup", "-server", host, "-port", port, "-token", apiToken, "-datastore", "main", "-id", "outcome-host", source}, &out, &errout); code != 0 {
		t.Fatalf("backup (%d): %s", code, errout.String())
	}
	return host, port, apiToken, dir
}

// A restore says in its exit code and last line whether everything came back:
// 0 complete, 3 finished with something left off (counted by kind), 1 failed
// (including -strict with something left off); -json puts one result object
// on stdout.
func TestRestoreSaysWhatItLeftOff(t *testing.T) {
	host, port, token, dir := outcomeServer(t)
	restore := func(dest string, extra ...string) (int, string, string) {
		t.Helper()
		var out, errout bytes.Buffer
		args := append([]string{"restore", "-server", host, "-port", port, "-token", token, "-datastore", "main", "-id", "outcome-host", "-dest", filepath.Join(dir, dest)}, extra...)
		code := run(args, &out, &errout)
		return code, out.String(), errout.String()
	}

	code, out, errout := restore("complete")
	if code != 0 || !strings.Contains(out, "everything came back") {
		t.Fatalf("complete restore: exit %d, stdout %q, stderr %q", code, out, errout)
	}

	code, out, errout = restore("partial", "-ignore-permissions")
	if code != 3 || !strings.Contains(out, "left off") || !strings.Contains(out, "permissions") {
		t.Fatalf("restore with something left off: exit %d (want 3), stdout %q, stderr %q", code, out, errout)
	}

	code, out, errout = restore("strict", "-ignore-permissions", "-strict")
	if code != 1 || !strings.Contains(out+errout, "left off") {
		t.Fatalf("-strict with something left off: exit %d (want 1), stdout %q, stderr %q", code, out, errout)
	}

	code, out, errout = restore("json", "-ignore-permissions", "-json")
	var got struct {
		Outcome string         `json:"outcome"`
		LeftOff map[string]int `json:"left_off"`
		Agent   string         `json:"agent_version"`
		Backup  struct {
			Datastore string `json:"datastore"`
			ID        string `json:"id"`
			Time      string `json:"time"`
		} `json:"backup"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("-json: stdout is not one JSON object (%v): %q (stderr %q, exit %d)", err, out, errout, code)
	}
	if code != 3 || got.Outcome != "partial" || got.LeftOff["permissions"] < 2 || got.Backup.Datastore != "main" || got.Backup.ID != "outcome-host" || got.Backup.Time == "" {
		t.Fatalf("-json: exit %d, %+v", code, got)
	}
}
