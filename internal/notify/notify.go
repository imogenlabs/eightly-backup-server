// Package notify delivers notifications to configured targets (webhook,
// gotify, SMTP). It is the real delivery layer behind the "test" button and
// the stale-backup watchdog.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/netguard"
)

// smtpDialTimeout bounds resolution + TCP connect to the SMTP server.
const smtpDialTimeout = 30 * time.Second

// smtpLookupIP resolves a host to IPs at dial time. It is a package var so the
// rebind regression test can model a host that resolves to an internal IP at the
// moment of dialing (the DNS-rebind window).
var smtpLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// dialSMTP resolves host, validates every resolved address through netguard's
// CheckIP, and opens a TCP connection pinned to the first address that passes —
// the same dial-time DNS-rebind defense netguard.Dialer applies to the HTTP
// egress paths. Pinning the connection to a validated IP closes the window
// between validate-time and dial-time where a malicious resolver could rebind a
// validate-safe hostname to an internal IP. host is returned to the dialer's
// real resolution but the connection is made to the pinned IP literal.
var dialSMTP = func(host, port string, allowPrivate bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), smtpDialTimeout)
	defer cancel()

	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		resolved, err := smtpLookupIP(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		ips = resolved
	}

	d := &net.Dialer{Timeout: smtpDialTimeout}
	var lastErr error
	for _, ip := range ips {
		if cerr := netguard.CheckIP(ip, allowPrivate); cerr != nil {
			lastErr = cerr
			continue
		}
		conn, derr := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if derr != nil {
			lastErr = derr
			continue
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%q resolved to no usable address", host)
	}
	return nil, lastErr
}

// guardedClient builds an HTTP client whose dialer refuses (or, with
// allowPrivate, permits) loopback/RFC1918/link-local destinations, closing the
// SSRF + DNS-rebinding window at connection time.
func guardedClient(allowPrivate bool) *http.Client {
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{DialContext: netguard.Dialer(allowPrivate)},
	}
}

// Send delivers subject/body to a single target. typ is "webhook", "gotify",
// or "smtp"; endpoint is the target URL (SMTP carries creds/recipients as URL
// userinfo + ?from=&to=, e.g. smtp://user:pass@host:587/?from=a@b&to=c@d).
// allowPrivate opts out of the SSRF egress guard for this target.
func Send(typ, endpoint string, allowPrivate bool, subject, body string) error {
	if err := netguard.ValidateURL(endpoint, allowPrivate); err != nil {
		return fmt.Errorf("notification target rejected: %w", err)
	}
	switch strings.ToLower(typ) {
	case "webhook":
		return sendWebhook(endpoint, allowPrivate, subject, body)
	case "gotify":
		return sendGotify(endpoint, allowPrivate, subject, body)
	case "smtp":
		return sendSMTP(endpoint, allowPrivate, subject, body)
	default:
		return fmt.Errorf("unsupported notification type %q", typ)
	}
}

// sendWebhook posts a superset JSON payload so a single endpoint works for the
// common homelab targets: "content" (Discord), "text" (Slack), "message"+
// "title" (ntfy/gotify-style).
func sendWebhook(endpoint string, allowPrivate bool, subject, body string) error {
	text := subject
	if body != "" {
		text += "\n" + body
	}
	payload := map[string]any{"content": text, "text": text, "title": subject, "message": body}
	return postJSON(endpoint, allowPrivate, payload)
}

func sendGotify(endpoint string, allowPrivate bool, subject, body string) error {
	return postJSON(endpoint, allowPrivate, map[string]any{"title": subject, "message": body, "priority": 5})
}

func postJSON(endpoint string, allowPrivate bool, payload map[string]any) error {
	buf, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := guardedClient(allowPrivate).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sendSMTP(endpoint string, allowPrivate bool, subject, body string) error {
	host, port, user, pass, from, to, err := parseSMTP(endpoint)
	if err != nil {
		return err
	}
	// smtp.SendMail does its own un-guarded dialing, which re-opens the
	// SSRF/DNS-rebind window after the validate-time check (EBS-111). Instead we
	// resolve + CheckIP + dial the pinned IP ourselves via dialSMTP and drive the
	// SMTP exchange over that connection — host is still passed as the server name
	// so STARTTLS cert verification and PlainAuth's host binding stay correct.
	conn, err := dialSMTP(host, port, allowPrivate)
	if err != nil {
		return fmt.Errorf("SMTP target rejected: %w", err)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}

	if user != "" {
		if ok, _ := client.Extension("AUTH"); ok {
			if err := client.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
				return err
			}
		}
	}

	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	msg := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s\r\n", from, to, subject, body))
	if _, err := wc.Write(msg); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// parseSMTP extracts SMTP connection details from a URL of the form
// smtp://[user[:pass]@]host[:port]/?from=<addr>&to=<addr>
func parseSMTP(endpoint string) (host, port, user, pass, from, to string, err error) {
	u, perr := url.Parse(endpoint)
	if perr != nil {
		return "", "", "", "", "", "", fmt.Errorf("invalid SMTP endpoint: %w", perr)
	}
	host = u.Hostname()
	if host == "" {
		return "", "", "", "", "", "", fmt.Errorf("SMTP endpoint missing host")
	}
	port = u.Port()
	if port == "" {
		port = "587"
	}
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	q := u.Query()
	from = q.Get("from")
	to = q.Get("to")
	if from == "" {
		from = user
	}
	if to == "" {
		return "", "", "", "", "", "", fmt.Errorf("SMTP endpoint missing ?to=<address>")
	}
	return host, port, user, pass, from, to, nil
}
