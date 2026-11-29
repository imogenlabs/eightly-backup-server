package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LoadServerCertificate reuses the Certificates page's pair. A partial or
// invalid pair is an operator error, never permission to replace a server's pin.
func LoadServerCertificate() (*tls.Certificate, error) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("EBS_TLS")), "off") {
		return nil, nil
	}
	certPath, keyPath := filepath.Join(certificateDir(), "proxy.pem"), filepath.Join(certificateDir(), "proxy.key")
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		if err := createServerCertificate(certPath, keyPath); err != nil {
			return nil, err
		}
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load server certificate from %s: %w; restore a matching proxy.pem and proxy.key, or set EBS_TLS=off for a TLS proxy", certificateDir(), err)
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		return nil, fmt.Errorf("protect TLS key: %w", err)
	}
	return &cert, nil
}

var interfaceAddrs = net.InterfaceAddrs

func createServerCertificate(certPath, keyPath string) error {
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	// Listing interfaces needs a netlink socket, which the packaged systemd unit
	// does not allow. Agents trust this certificate by fingerprint, so the
	// addresses are a convenience: without them the server must still start.
	addrs, err := interfaceAddrs()
	if err != nil {
		addrs = nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host, "localhost"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(certificateDir(), 0755); err != nil {
		return err
	}
	// Exclusive creation prevents another startup from overwriting either file.
	// An interrupted creation remains visible as an incomplete pair on restart.
	if err := writeNewPEM(keyPath, "PRIVATE KEY", keyDER, 0600); err != nil {
		return err
	}
	return writeNewPEM(certPath, "CERTIFICATE", der, 0644)
}

func writeNewPEM(path, kind string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: kind, Bytes: der})
	return errors.Join(err, f.Close())
}
