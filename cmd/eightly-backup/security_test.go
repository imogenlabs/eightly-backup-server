package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// SA-010: every response carries the security headers.
func TestSecurityHeaders_Present(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	want := map[string]string{
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp == "" {
		t.Error("missing Content-Security-Policy")
	} else if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP too permissive / missing directives: %q", csp)
	}
}

// HSTS is only set under TLS, not on plain HTTP.
func TestSecurityHeaders_HSTSOnlyUnderTLS(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	plain := httptest.NewRequest(http.MethodGet, "http://x/", nil)
	prec := httptest.NewRecorder()
	h.ServeHTTP(prec, plain)
	if prec.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must not be set on plain HTTP")
	}

	tlsReq := httptest.NewRequest(http.MethodGet, "https://x/", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	trec := httptest.NewRecorder()
	h.ServeHTTP(trec, tlsReq)
	if trec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("HSTS must be set under TLS")
	}

	// X-Forwarded-Proto: https (proxy-terminated TLS) should also set HSTS.
	fwd := httptest.NewRequest(http.MethodGet, "http://x/", nil)
	fwd.Header.Set("X-Forwarded-Proto", "https")
	frec := httptest.NewRecorder()
	h.ServeHTTP(frec, fwd)
	if frec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("HSTS must be set when X-Forwarded-Proto is https")
	}
}
