package tlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// newTLSServer starts an HTTPS test server with a freshly generated, unique
// self-signed cert and returns it plus the lowercase-hex SHA256 fingerprint of
// its leaf certificate. (httptest's built-in cert is shared across servers, so
// we mint our own to exercise distinct-fingerprint scenarios.)
func newTLSServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	cert := genCert(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return srv, Fingerprint(leaf.Raw)
}

func genCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "ebs-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func clientFor(cfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg},
	}
}

func TestFirstContactCapturesAndPersists(t *testing.T) {
	srv, want := newTLSServer(t)

	var mu sync.Mutex
	var persisted string
	cfg, observed := New("", func(fp string) error {
		mu.Lock()
		defer mu.Unlock()
		persisted = fp
		return nil
	})

	resp, err := clientFor(cfg).Get(srv.URL)
	if err != nil {
		t.Fatalf("first contact should succeed (TOFU capture): %v", err)
	}
	resp.Body.Close()

	mu.Lock()
	got := persisted
	mu.Unlock()
	if got != want {
		t.Fatalf("persisted fingerprint = %q, want %q", got, want)
	}
	if *observed != want {
		t.Fatalf("observed fingerprint = %q, want %q", *observed, want)
	}
}

func TestChangedCertAfterPinIsRejected(t *testing.T) {
	srv, fp := newTLSServer(t)

	// Pin to a DIFFERENT fingerprint to simulate a server whose cert changed
	// (MITM / re-key) after the pin was recorded.
	bogus := "0000000000000000000000000000000000000000000000000000000000000000"
	cfg, _ := New(bogus, func(string) error {
		t.Fatal("persist must not be called when a pin is already set")
		return nil
	})

	resp, err := clientFor(cfg).Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("changed cert must be rejected; server fp=%s", fp)
	}
}

func TestMatchingPinIsAccepted(t *testing.T) {
	srv, fp := newTLSServer(t)

	cfg, _ := New(fp, func(string) error {
		t.Fatal("persist must not be called when a pin is already set")
		return nil
	})

	resp, err := clientFor(cfg).Get(srv.URL)
	if err != nil {
		t.Fatalf("matching pin should connect: %v", err)
	}
	resp.Body.Close()
}

func TestEnforcedAfterFirstContactWithinSameConfig(t *testing.T) {
	srv1, _ := newTLSServer(t)
	srv2, fp2 := newTLSServer(t)

	cfg, _ := New("", func(string) error { return nil })

	// First contact against srv1 captures srv1's cert.
	r1, err := clientFor(cfg).Get(srv1.URL)
	if err != nil {
		t.Fatalf("first contact: %v", err)
	}
	r1.Body.Close()

	// The SAME config must now enforce srv1's pin and refuse srv2's cert.
	r2, err := clientFor(cfg).Get(srv2.URL)
	if err == nil {
		r2.Body.Close()
		t.Fatalf("second contact to a different cert (%s) must be rejected after TOFU capture", fp2)
	}
}

func TestSystemTrustStoreCertAccepted(t *testing.T) {
	// A cert chaining to a provided RootCAs (acting as the trust store) is
	// accepted without capture, exercising the genuine-validation path.
	srv, _ := newTLSServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	var persistCalled bool
	cfg, _ := New("", func(string) error { persistCalled = true; return nil })
	cfg.RootCAs = pool

	resp, err := clientFor(cfg).Get(srv.URL)
	if err != nil {
		t.Fatalf("trusted cert should validate: %v", err)
	}
	resp.Body.Close()
	if persistCalled {
		t.Fatal("trusted cert should not trigger TOFU capture/persist")
	}
}
