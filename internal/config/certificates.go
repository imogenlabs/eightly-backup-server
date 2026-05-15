package config

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const certDir = "/etc/eightly-backup"

type CertificateInfo struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	Fingerprint string   `json:"fingerprint"`
	SAN         []string `json:"san"`
}

func GetCertificateInfo() (*CertificateInfo, error) {
	certPath := filepath.Join(certDir, "proxy.pem")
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
	certBlock, _ := pem.Decode([]byte(certPEM))
	if certBlock == nil {
		return fmt.Errorf("invalid certificate PEM")
	}
	if _, err := x509.ParseCertificate(certBlock.Bytes); err != nil {
		return fmt.Errorf("invalid certificate: %w", err)
	}

	keyBlock, _ := pem.Decode([]byte(keyPEM))
	if keyBlock == nil {
		return fmt.Errorf("invalid private key PEM")
	}
	if _, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err != nil {
		// try EC and RSA PKCS1 as fallbacks
		if _, err2 := x509.ParseECPrivateKey(keyBlock.Bytes); err2 != nil {
			if _, err3 := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err3 != nil {
				return fmt.Errorf("invalid private key: could not parse as PKCS8, EC, or PKCS1")
			}
		}
	}

	if err := os.MkdirAll(certDir, 0755); err != nil {
		return fmt.Errorf("create cert dir: %w", err)
	}

	certPath := filepath.Join(certDir, "proxy.pem")
	keyPath := filepath.Join(certDir, "proxy.key")

	if err := os.WriteFile(certPath, []byte(certPEM), 0644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}

	return nil
}
