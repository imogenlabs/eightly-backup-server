package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
)

// The route snapshots the certificate loaded by the listener, rather than a
// pending upload on disk. The central /api/config/ policy requires an admin.
func registerServerFingerprint(mux *http.ServeMux, cert *tls.Certificate) {
	fingerprint := ""
	if cert != nil {
		fingerprint = tlspin.Fingerprint(cert.Certificate[0])
		log.Printf("[tls] server certificate SHA-256 fingerprint: %s", fingerprint)
	}
	port := strings.TrimPrefix(os.Getenv("EBS_PORT"), ":")
	if port == "" {
		port = "8007"
	}
	mux.HandleFunc("GET /api/config/fingerprint", func(w http.ResponseWriter, r *http.Request) {
		connection := "direct"
		// Forwarded headers describe the browser-facing proxy even when its
		// upstream connection also uses TLS. Match the forwarded-proto convention
		// used by isHTTPSRequest; a forwarded host also identifies a proxy.
		if r.Header.Get("X-Forwarded-Proto") != "" || r.Header.Get("X-Forwarded-Host") != "" {
			connection = "proxy"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"fingerprint": fingerprint, "enabled": cert != nil, "connection": connection, "port": port}})
	})
}
