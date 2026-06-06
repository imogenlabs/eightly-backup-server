// Package notify delivers notifications to configured targets (webhook,
// gotify, SMTP). It is the real delivery layer behind the "test" button and
// the stale-backup watchdog.
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

// Send delivers subject/body to a single target. typ is "webhook", "gotify",
// or "smtp"; endpoint is the target URL (SMTP carries creds/recipients as URL
// userinfo + ?from=&to=, e.g. smtp://user:pass@host:587/?from=a@b&to=c@d).
func Send(typ, endpoint, subject, body string) error {
	switch strings.ToLower(typ) {
	case "webhook":
		return sendWebhook(endpoint, subject, body)
	case "gotify":
		return sendGotify(endpoint, subject, body)
	case "smtp":
		return sendSMTP(endpoint, subject, body)
	default:
		return fmt.Errorf("unsupported notification type %q", typ)
	}
}

// sendWebhook posts a superset JSON payload so a single endpoint works for the
// common homelab targets: "content" (Discord), "text" (Slack), "message"+
// "title" (ntfy/gotify-style).
func sendWebhook(endpoint, subject, body string) error {
	text := subject
	if body != "" {
		text += "\n" + body
	}
	payload := map[string]any{"content": text, "text": text, "title": subject, "message": body}
	return postJSON(endpoint, payload)
}

func sendGotify(endpoint, subject, body string) error {
	return postJSON(endpoint, map[string]any{"title": subject, "message": body, "priority": 5})
}

func postJSON(endpoint string, payload map[string]any) error {
	buf, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sendSMTP(endpoint, subject, body string) error {
	host, port, user, pass, from, to, err := parseSMTP(endpoint)
	if err != nil {
		return err
	}
	msg := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s\r\n", from, to, subject, body))
	var auth smtp.Auth
	if user != "" {
		auth = smtp.PlainAuth("", user, pass, host)
	}
	return smtp.SendMail(host+":"+port, auth, from, []string{to}, msg)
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
