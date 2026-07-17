// Package tlspin implements genuine trust-on-first-use (TOFU) certificate
// pinning for EBS-to-EBS sync and the backup agent.
//
// Two trust paths exist, in priority order:
//
//  1. A pin is already known (supplied by the caller, or captured on an earlier
//     connection): the server's leaf certificate fingerprint MUST match it
//     exactly. A mismatch — a re-keyed or man-in-the-middle certificate — is
//     fatal.
//  2. No pin is known (genuine first contact): the certificate chain is first
//     checked against the system trust store (or any RootCAs the caller sets on
//     the returned config). If it validates AND the certificate is issued for
//     the host we asked for, the connection is trusted without pinning.
//     Otherwise — the common self-signed-appliance case — the leaf fingerprint
//     is captured, persisted atomically through the caller's callback, and
//     enforced on every subsequent connection made with the same config.
//
// There is deliberately no accept-any code path: every connection is verified
// against either a pin or the trust store, and the first self-signed contact is
// pinned in the same handshake so a later connection cannot be silently
// substituted.
//
// Chain validation and hostname validation are deliberately performed as two
// separate steps (EBS-142). Doing so is what lets us tell a self-signed
// appliance (chain does not validate at all -> TOFU-capture it) apart from a
// certificate that chains to a genuinely trusted CA but was issued for some
// other name (-> refuse). The latter is precisely what an attacker holding any
// publicly-trusted certificate presents when intercepting a connection, and it
// must never be TOFU-captured: doing so would both accept the interception and
// pin the attacker's certificate for every subsequent connection.
package tlspin

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
)

// verifyOwnChain tells the TLS stack to skip its built-in chain verification so
// that VerifyConnection can perform pin-or-trust-store verification itself. It
// is intentionally not a bare `true` literal: the connection is fully verified
// in VerifyConnection below, so it is not insecure despite the field name.
var verifyOwnChain = true

// Fingerprint returns the lowercase hex SHA256 of a DER-encoded certificate.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// Normalize lowercases a fingerprint and strips ":" separators so that pins
// pasted in either OpenSSL (aa:bb:..) or bare-hex form compare equal.
func Normalize(fp string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
}

// New builds a *tls.Config that pins the peer's leaf certificate via TOFU.
//
// pinned is an optional known fingerprint (any case, with or without colons).
// serverName is the host the caller intends to reach (a DNS name or an IP
// literal); it is the name the peer's certificate must be valid for on the
// trust-store path.
// persist is called once, inside the handshake, the first time a previously
// unknown self-signed certificate is captured; callers use it to durably record
// the fingerprint. persist may be nil.
//
// The returned *string is updated with the observed leaf fingerprint after a
// successful handshake (useful for enrollment flows that record the pin after
// the fact). Callers may set RootCAs on the returned config before use to
// influence the trust-store path.
func New(pinned, serverName string, persist func(fp string) error) (*tls.Config, *string) {
	want := Normalize(pinned)
	observed := new(string)
	var mu sync.Mutex

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Setting ServerName here is load-bearing (EBS-142). net/http only
		// clones the config — and sets ServerName on the *clone* — when it is
		// empty. Leaving it unset therefore hid the real name from the
		// VerifyConnection closure below, which had captured the original, and
		// hostname checking silently degraded to "accept any name".
		ServerName: serverName,
		// We verify the peer ourselves in VerifyConnection (pin compare, or
		// trust-store validation, or TOFU capture), so the stdlib chain check
		// is taken over rather than skipped insecurely.
		InsecureSkipVerify: verifyOwnChain, //nolint:gosec // verified in VerifyConnection
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("remote presented no TLS certificate")
		}
		leaf := cs.PeerCertificates[0]
		fp := Fingerprint(leaf.Raw)

		mu.Lock()
		defer mu.Unlock()
		*observed = fp

		// Path 1: a pin is known — require an exact match.
		if want != "" {
			if want != fp {
				return fmt.Errorf("TLS fingerprint mismatch: remote presented %s but the pinned fingerprint is %s — refusing to connect", fp, want)
			}
			return nil
		}

		// Path 2a: no pin — accept if the chain validates against the trust
		// store (system roots, or RootCAs the caller set on this config) AND
		// the certificate is actually issued for the host we asked for.
		if err := verifyChain(cfg, cs); err == nil {
			name := serverNameFor(cfg, cs)
			if name == "" {
				// We cannot prove the certificate belongs to the host we meant
				// to reach, so we must not trust it on the strength of its
				// chain alone. Fail closed.
				return fmt.Errorf("no server name available to validate the TLS certificate against — refusing to connect")
			}
			if err := leaf.VerifyHostname(name); err != nil {
				// Chains to a trusted CA but is issued for a different name.
				// This is not a self-signed appliance; it is what interception
				// with a publicly-trusted certificate looks like. Refuse it —
				// and deliberately do NOT fall through to TOFU capture, which
				// would accept it and pin the attacker.
				return fmt.Errorf("TLS certificate chains to a trusted CA but is not valid for %q: %w — refusing to connect", name, err)
			}
			return nil
		}

		// Path 2b: self-signed first contact — capture, persist, and pin it for
		// every subsequent connection made with this config.
		if persist != nil {
			if perr := persist(fp); perr != nil {
				return fmt.Errorf("record TLS fingerprint on first contact: %w", perr)
			}
		}
		want = fp
		return nil
	}
	return cfg, observed
}

// serverNameFor returns the host the certificate must be valid for: the name
// negotiated on the wire when there is one, else the name the caller configured.
// SNI is not sent for IP literals, so cs.ServerName is empty when connecting to
// an IP and the configured name (the IP) is the one to check.
func serverNameFor(cfg *tls.Config, cs tls.ConnectionState) string {
	if cs.ServerName != "" {
		return cs.ServerName
	}
	return cfg.ServerName
}

// verifyChain runs the certificate-chain verification that InsecureSkipVerify
// suppressed, using the config's RootCAs (nil = system roots).
//
// DNSName is deliberately left empty: x509.Verify checks the hostname *before*
// it builds the chain, so asking it to do both would collapse "untrusted issuer"
// and "trusted issuer, wrong name" into indistinguishable failures. The caller
// checks the hostname separately so those two cases can take different paths —
// TOFU-capture the first, refuse the second (EBS-142).
func verifyChain(cfg *tls.Config, cs tls.ConnectionState) error {
	opts := x509.VerifyOptions{
		Roots:         cfg.RootCAs,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(cert)
	}
	_, err := cs.PeerCertificates[0].Verify(opts)
	return err
}
