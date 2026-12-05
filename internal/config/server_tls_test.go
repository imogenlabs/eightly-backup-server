package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestServerCertificateCreatedAndReused(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EBS_CONFIG_DIR", dir)
	t.Setenv("EBS_TLS", "")
	first, err := LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	key, ok := first.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve.Params().Name != "P-256" {
		t.Fatal("want ECDSA P-256")
	}
	hostname, _ := os.Hostname()
	if leaf.Subject.CommonName != hostname || !slices.Contains(leaf.DNSNames, hostname) || !slices.Contains(leaf.DNSNames, "localhost") {
		t.Fatalf("names: %+v", leaf)
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ip, _, _ := net.ParseCIDR(a.String())
		if ip != nil && !slices.ContainsFunc(leaf.IPAddresses, func(got net.IP) bool { return got.Equal(ip) }) {
			t.Errorf("missing IP %s", ip)
		}
	}
	if leaf.NotAfter.Before(time.Now().AddDate(9, 11, 0)) {
		t.Fatal("want ten year validity")
	}
	info, err := os.Stat(filepath.Join(dir, "proxy.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode: %o", info.Mode().Perm())
	}
	second, err := LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatal("certificate changed across restart")
	}
	// An operator-uploaded pair is the same pair the listener loads.
	raw, _ := os.ReadFile(filepath.Join(dir, "proxy.pem"))
	keyRaw, _ := os.ReadFile(filepath.Join(dir, "proxy.key"))
	if err := SaveCertificate(string(raw), string(keyRaw)); err != nil {
		t.Fatal(err)
	}
	uploaded, err := LoadServerCertificate()
	if err != nil || !bytes.Equal(uploaded.Certificate[0], first.Certificate[0]) {
		t.Fatalf("uploaded pair not reused: %v", err)
	}
}

func TestServerCertificateNeverReplacesBrokenPair(t *testing.T) {
	for _, name := range []string{"proxy.pem", "proxy.key"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("EBS_CONFIG_DIR", dir)
			t.Setenv("EBS_TLS", "")
			path := filepath.Join(dir, name)
			os.WriteFile(path, []byte("keep me"), 0600)
			if _, err := LoadServerCertificate(); err == nil {
				t.Fatal("wanted incomplete pair error")
			}
			got, _ := os.ReadFile(path)
			if string(got) != "keep me" {
				t.Fatal("existing material replaced")
			}
		})
	}
}

// The packaged unit restricts sockets to AF_INET/AF_INET6/AF_UNIX, so listing
// interfaces fails with "address family not supported". Startup must survive it.
func TestServerCertificateWithoutInterfaceList(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EBS_CONFIG_DIR", dir)
	t.Setenv("EBS_TLS", "")
	orig := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) {
		return nil, &net.OpError{Op: "route", Net: "ip+net", Err: os.NewSyscallError("netlinkrib", os.ErrPermission)}
	}
	t.Cleanup(func() { interfaceAddrs = orig })
	cert, err := LoadServerCertificate()
	if err != nil {
		t.Fatalf("server refused to start without an interface list: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.IPAddresses) != 0 || !slices.Contains(leaf.DNSNames, "localhost") {
		t.Fatalf("names: %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
}

func TestServerTLSOff(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "absent")
	t.Setenv("EBS_CONFIG_DIR", dir)
	t.Setenv("EBS_TLS", "off")
	cert, err := LoadServerCertificate()
	if err != nil || cert != nil {
		t.Fatalf("TLS off: %v %v", cert, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("TLS off created certificate directory")
	}
}

func TestSaveCertificateRejectsMismatchedPair(t *testing.T) {
	t.Setenv("EBS_TLS", "")
	a, b := t.TempDir(), t.TempDir()
	t.Setenv("EBS_CONFIG_DIR", a)
	LoadServerCertificate()
	t.Setenv("EBS_CONFIG_DIR", b)
	LoadServerCertificate()
	cert, _ := os.ReadFile(filepath.Join(a, "proxy.pem"))
	key, _ := os.ReadFile(filepath.Join(b, "proxy.key"))
	if _, err := tls.X509KeyPair(cert, key); err == nil {
		t.Fatal("test keys should differ")
	}
	if err := SaveCertificate(string(cert), string(key)); err == nil {
		t.Fatal("accepted mismatched certificate and key")
	}
}
