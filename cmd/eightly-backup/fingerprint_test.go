package main

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/config"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

func TestFingerprintAdminOnlyAndMatchesServedCertificate(t *testing.T) {
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	cert, err := config.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	svc, err := auth.NewService(filepath.Join(dir, "users.json"), filepath.Join(dir, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.Store.Create("owner", "", "admin", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	user, err := svc.Store.Create("member", "", "user", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	svc.TokenVerifier = func(token string) (string, string, bool) {
		switch token {
		case "admin":
			return admin.ID, "admin", true
		case "user":
			return user.ID, "user", true
		}
		return "", "", false
	}
	mux := http.NewServeMux()
	registerServerFingerprint(mux, cert)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer("", svc.Middleware(mux))
	go srv.Serve(newProtocolListener(raw, cert, time.Second, 8, srv.ConnState))
	defer srv.Close()
	tlsCfg, _ := tlspin.New(tlspin.Fingerprint(cert.Certificate[0]), "127.0.0.1", nil)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	defer client.CloseIdleConnections()
	// A different certificate uploaded on disk does not change the running pin.
	oldDir := os.Getenv("EBS_CONFIG_DIR")
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	config.LoadServerCertificate()
	replacement, _ := os.ReadFile(filepath.Join(os.Getenv("EBS_CONFIG_DIR"), "proxy.pem"))
	replacementKey, _ := os.ReadFile(filepath.Join(os.Getenv("EBS_CONFIG_DIR"), "proxy.key"))
	t.Setenv("EBS_CONFIG_DIR", oldDir)
	if err := config.SaveCertificate(string(replacement), string(replacementKey)); err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"http", "https"} {
		for _, token := range []string{"", "user", "admin"} {
			req, _ := http.NewRequest(http.MethodGet, scheme+"://"+raw.Addr().String()+"/api/config/fingerprint", nil)
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]int{"": 401, "user": 403, "admin": 200}[token]
			if resp.StatusCode != want {
				t.Fatalf("%s %q: got %d want %d", scheme, token, resp.StatusCode, want)
			}
			if token == "admin" {
				var body struct {
					Success bool `json:"success"`
					Data    struct {
						Fingerprint string `json:"fingerprint"`
						Enabled     bool   `json:"enabled"`
					} `json:"data"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if !body.Success || !body.Data.Enabled || body.Data.Fingerprint != tlspin.Fingerprint(cert.Certificate[0]) {
					t.Fatalf("wrong running pin: %+v", body)
				}
				if resp.TLS != nil && body.Data.Fingerprint != tlspin.Fingerprint(resp.TLS.PeerCertificates[0].Raw) {
					t.Fatal("pin does not match served certificate")
				}
			}
			resp.Body.Close()
		}
	}
}

func TestFingerprintDisabled(t *testing.T) {
	mux := http.NewServeMux()
	registerServerFingerprint(mux, (*tls.Certificate)(nil))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/config/fingerprint", nil))
	var body struct {
		Data struct {
			Fingerprint string
			Enabled     bool
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.Enabled || body.Data.Fingerprint != "" {
		t.Fatalf("disabled: %s", rec.Body.String())
	}
}

func TestFingerprintConnectionContext(t *testing.T) {
	t.Setenv("EBS_PORT", "8017")
	for _, tc := range []struct{ name, scheme, proto, host, connection string }{
		{"direct HTTP", "http", "", "", "direct"},
		{"direct HTTPS", "https", "", "", "direct"},
		{"TLS proxy", "http", "https", "backup.example", "proxy"},
		{"forwarded proto only", "http", "https", "", "proxy"},
		{"forwarded host only", "http", "", "backup.example", "proxy"},
		{"proxy with TLS upstream", "https", "https", "backup.example", "proxy"},
		{"HTTP proxy", "http", "http", "backup.example", "proxy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			registerServerFingerprint(mux, nil)
			req := httptest.NewRequest("GET", tc.scheme+"://internal:8017/api/config/fingerprint", nil)
			req.Header.Set("X-Forwarded-Proto", tc.proto)
			req.Header.Set("X-Forwarded-Host", tc.host)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var body struct {
				Data struct{ Connection, Port string }
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Data.Connection != tc.connection || body.Data.Port != "8017" {
				t.Fatalf("want connection=%s port=8017, got %s", tc.connection, rec.Body.String())
			}
		})
	}
}
