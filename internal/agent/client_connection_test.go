package agent

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/config"
	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
)

func TestAgentPrivateConnectionLearnsAndPersistsPin(t *testing.T) {
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	first, err := config.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	second, err := config.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	var active atomic.Pointer[tls.Certificate]
	active.Store(first)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"data":{"ok":true}}`))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return active.Load(), nil }}
	server.StartTLS()
	server.TLS.Certificates = nil // StartTLS installs a default; this fixture rotates through GetCertificate.
	defer server.Close()
	u, _ := url.Parse(server.URL)
	host, portText, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portText)
	c := newClient(host, port, "", "", true)
	if err := c.getJSON("/", nil); err != nil {
		t.Fatal(err)
	}
	c.http.CloseIdleConnections()
	if c.Fingerprint != tlspin.Fingerprint(first.Certificate[0]) {
		t.Fatal("did not learn fingerprint")
	}
	path, err := pinPath(host, port)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != c.Fingerprint {
		t.Fatal("pin not persisted")
	}
	if err := ownerfile.Check(path); err != nil {
		t.Fatalf("pin is not owner-only: %v", err)
	}
	again := newClient(host, port, "", "", true)
	if err := again.getJSON("/", nil); err != nil {
		t.Fatal(err)
	}
	again.http.CloseIdleConnections()
	active.Store(second)
	changed := newClient(host, port, "", "", true)
	if err := changed.getJSON("/", nil); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") || !strings.Contains(err.Error(), "verify") || !strings.Contains(err.Error(), path) {
		t.Fatalf("want actionable changed certificate refusal: %v", err)
	}
	data, _ = os.ReadFile(path)
	if strings.TrimSpace(string(data)) != c.Fingerprint {
		t.Fatal("changed server replaced stored pin")
	}
}

func TestAgentExplicitFingerprintIsCheckedAndStored(t *testing.T) {
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"success":true}`)) }))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	host, pt, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(pt)
	wrong := newClient(host, port, "", strings.Repeat("0", 64), true)
	if err := wrong.getJSON("/", nil); err == nil {
		t.Fatal("wrong explicit pin accepted")
	}
	fp := tlspin.Fingerprint(server.Certificate().Raw)
	correct := newClient(host, port, "", fp, true)
	defer correct.http.CloseIdleConnections()
	if err := correct.getJSON("/", nil); err != nil {
		t.Fatal(err)
	}
	path, _ := pinPath(host, port)
	got, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(got)) != fp {
		t.Fatalf("explicit pin not stored: %s %v", got, err)
	}
}

func TestAgentPinFailureStopsBeforeSendingToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EBS_AGENT_CONFIG_DIR", dir)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("request sent with corrupt pin") }))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	host, pt, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(pt)
	path, _ := pinPath(host, port)
	os.MkdirAll(filepath.Dir(path), 0700)
	os.WriteFile(path, []byte("broken"), 0600)
	c := newClient(host, port, "secret", "", true)
	if err := c.getJSON("/", nil); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("corrupt pin: %v", err)
	}
}
