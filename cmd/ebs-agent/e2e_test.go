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

// Exercise the real CLI, auth, token minting, enrollment, backup, chunk store,
// and reader handlers over TLS. Every file and credential lives in TempDir.
func TestEnrollBackupRestoreTLS(t *testing.T) {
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
	service.TokenVerifier = func(token string) (string, string, bool) { return configMgr.VerifyAPIToken(token, time.Now()) }
	store := ds.TestConfig("main", filepath.Join(dir, "store"))
	store.Owner = owner.ID
	if err := os.MkdirAll(store.Path, 0700); err != nil {
		t.Fatal(err)
	}
	stores := ds.NewTestManager(store)
	sessions := session.NewSessionManager(stores)
	defer sessions.Close()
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
	defer server.Close()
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
	host, port, _ := net.SplitHostPort(u.Host)
	runCommand := func(args ...string) string {
		t.Helper()
		var out, errout bytes.Buffer
		if code := run(args, &out, &errout); code != 0 {
			t.Fatalf("%s failed (%d): %s", args[0], code, errout.String())
		}
		t.Logf("ebs-agent %s: %s", args[0], strings.TrimSpace(out.String()))
		return out.String()
	}
	tokenPath := filepath.Join(dir, "agent.token")
	runCommand("enroll", "-server", host, "-port", port, "-fingerprint", tlspin.Fingerprint(cert.Certificate[0]), "-token", minted.Data.Token, "-out", tokenPath)
	tokenBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	apiToken := strings.TrimSpace(string(tokenBytes))
	source := filepath.Join(dir, "source")
	if err := os.MkdirAll(filepath.Join(source, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	payloads := map[string][]byte{"hello.txt": []byte("A backup that restores.\n"), "sub/bytes.bin": {0, 1, 2, 3, 255, 128, 0, 42}, "empty": {}}
	for name, data := range payloads {
		if err := os.WriteFile(filepath.Join(source, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"backup", "-server", host, "-port", port, "-token", apiToken, "-datastore", "main", source, "--id", "test-host"}
	if out := runCommand(args...); !strings.Contains(out, "OK: 3 files") {
		t.Fatal(out)
	}
	dest := filepath.Join(dir, "restored")
	runCommand("restore", "-server", host, "-port", port, "-token", apiToken, "-datastore", "main", "-id", "test-host", "-dest", dest)
	for name, want := range payloads {
		// The source folder keeps its own name in the backup (EBS-203).
		got, err := os.ReadFile(filepath.Join(dest, "source", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("restored bytes differ: %s", name)
		}
	}
	t.Log("3 restored files compared byte-for-byte over TLS")
}
