package config

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func certificateDir() string {
	if dir := os.Getenv("EBS_CONFIG_DIR"); dir != "" {
		return dir
	}
	return "/etc/eightly-backup"
}

type CertificateInfo struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	Fingerprint string   `json:"fingerprint"`
	SAN         []string `json:"san"`
}

func GetCertificateInfo() (*CertificateInfo, error) {
	certPath := filepath.Join(certificateDir(), "proxy.pem")
	data, err := os.ReadFile(certPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read cert: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", certPath)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse cert: %w", err)
	}

	fp := sha256.Sum256(cert.Raw)
	var fpParts []string
	for _, b := range fp {
		fpParts = append(fpParts, fmt.Sprintf("%02X", b))
	}

	return &CertificateInfo{
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		NotBefore:   cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    cert.NotAfter.UTC().Format(time.RFC3339),
		Fingerprint: strings.Join(fpParts, ":"),
		SAN:         cert.DNSNames,
	}, nil
}

func SaveCertificate(certPEM, keyPEM string) error {
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("invalid certificate and key pair: %w", err)
	}

	if err := os.MkdirAll(certificateDir(), 0755); err != nil {
		return fmt.Errorf("create cert dir: %w", err)
	}

	certPath := filepath.Join(certificateDir(), "proxy.pem")
	keyPath := filepath.Join(certificateDir(), "proxy.key")

	if err := os.WriteFile(certPath, []byte(certPEM), 0644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}

	return os.Chmod(keyPath, 0600)
}
