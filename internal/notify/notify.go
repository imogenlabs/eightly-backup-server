// Package notify delivers notifications to configured targets (webhook,
// gotify, SMTP). It is the real delivery layer behind the "test" button and
// the stale-backup watchdog.
package notify

import (
	"bytes"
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
	// Re-validate the SMTP host (smtp.SendMail does its own dialing, so the
	// guarded dialer doesn't cover it).
	if verr := netguard.ValidateHost(host, allowPrivate); verr != nil {
		return fmt.Errorf("SMTP target rejected: %w", verr)
	}
	msg := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s\r\n", from, to, subject, body))
	var auth smtp.Auth
	if user != "" {
		auth = smtp.PlainAuth("", user, pass, host)
	}
	return smtp.SendMail(net.JoinHostPort(host, port), auth, from, []string{to}, msg)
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
