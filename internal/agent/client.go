package agent

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// client is the agent's own minimal, portable EBS HTTP client (bearer-token +
// TOFU TLS pinning). It is intentionally decoupled from the server-side
// syncengine package so the agent builds on Windows/macOS/Linux without dragging
// in non-portable server dependencies.
type client struct {
	baseURL     string
	token       string
	http        *http.Client
	Fingerprint string
}

func newClient(host string, port int, token, pinned string) *client {
	base := "https://" + host
	if port != 0 && port != 443 {
		base = fmt.Sprintf("https://%s:%d", host, port)
	}
	c := &client{baseURL: strings.TrimRight(base, "/"), token: token}
	want := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pinned), ":", ""))
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // pinned below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return fmt.Errorf("remote presented no TLS certificate")
			}
			sum := sha256.Sum256(raw[0])
			fp := hex.EncodeToString(sum[:])
			c.Fingerprint = fp
			if want != "" && want != fp {
				return fmt.Errorf("TLS fingerprint mismatch: server presented %s, expected %s", fp, want)
			}
			return nil
		},
	}
	c.http = &http.Client{Timeout: 2 * time.Hour, Transport: &http.Transport{TLSClientConfig: tlsCfg, ResponseHeaderTimeout: 60 * time.Second}}
	return c
}

func (c *client) do(req *http.Request) (*http.Response, error) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", c.baseURL, err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, fmt.Errorf("server rejected the API token (401)")
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("%s returned %s: %s", req.URL.Path, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (c *client) getJSON(path string, out interface{}) error {
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var env struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
		Error   string          `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return err
	}
	if !env.Success {
		return fmt.Errorf("server error on %s: %s", path, env.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

func (c *client) postJSON(path string, body, out interface{}) error {
	buf, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	var env struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
		Error   string          `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return err
	}
	if !env.Success {
		return fmt.Errorf("server error on %s: %s", path, env.Error)
	}
	return json.Unmarshal(env.Data, out)
}

func (c *client) CreateSession(datastore, typ, id, backupTime string) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	body := map[string]string{"store": datastore, "backup_type": typ, "backup_id": id, "backup_time": backupTime}
	if err := c.postJSON("/api/backup", body, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", fmt.Errorf("server returned empty session id")
	}
	return out.ID, nil
}

func (c *client) CheckChunks(sessionID string, digests []string) ([]string, error) {
	var out struct {
		Missing []string `json:"missing"`
	}
	if err := c.postJSON("/api/backup/"+url.PathEscape(sessionID)+"/check-chunks", map[string]interface{}{"digests": digests}, &out); err != nil {
		return nil, err
	}
	return out.Missing, nil
}

func (c *client) UploadChunk(sessionID, digest string, data []byte) error {
	req, _ := http.NewRequest(http.MethodPost, c.baseURL+"/api/backup/"+url.PathEscape(sessionID)+"/chunk", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Chunk-Digest", digest)
	req.Header.Set("X-Chunk-Mode", "compressed") // agent compresses before upload
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c *client) UploadFile(sessionID, action, filename string, data []byte) error {
	p := fmt.Sprintf("/api/backup/%s/%s?filename=%s", url.PathEscape(sessionID), action, url.QueryEscape(filename))
	req, _ := http.NewRequest(http.MethodPost, c.baseURL+p, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c *client) FinishSession(sessionID string) error {
	req, _ := http.NewRequest(http.MethodPost, c.baseURL+"/api/backup/"+url.PathEscape(sessionID)+"/finish", nil)
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c *client) CancelSession(sessionID string) error {
	req, _ := http.NewRequest(http.MethodDelete, c.baseURL+"/api/backup/"+url.PathEscape(sessionID), nil)
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c *client) ListSnapshots(datastore, typ, id string) ([]string, error) {
	var snaps []struct {
		Timestamp string `json:"timestamp"`
	}
	p := fmt.Sprintf("/api/reader/%s/%s/%s", url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id))
	if err := c.getJSON(p, &snaps); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, s.Timestamp)
	}
	return out, nil
}

func (c *client) GetManifest(datastore, typ, id, ts string) (*chunkfmt.Manifest, error) {
	var m chunkfmt.Manifest
	p := fmt.Sprintf("/api/reader/%s/%s/%s/%s", url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts))
	if err := c.getJSON(p, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (c *client) GetFile(datastore, typ, id, ts, filename string) ([]byte, error) {
	p := fmt.Sprintf("/api/reader/%s/%s/%s/%s/%s", url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts), url.PathEscape(filename))
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+p, nil)
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func (c *client) GetChunk(datastore, digest string) ([]byte, error) {
	p := fmt.Sprintf("/api/reader/%s/chunk/%s", url.PathEscape(datastore), url.PathEscape(digest))
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+p, nil)
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// enroll exchanges a single-use enrollment token for a per-agent API token via
// the public /api/agents/enroll endpoint (no Authorization header needed).
func (c *client) enroll(enrollToken, agentName string) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	if err := c.postJSON("/api/agents/enroll", map[string]string{"token": enrollToken, "agent": agentName}, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", fmt.Errorf("server returned no token")
	}
	return out.Token, nil
}
