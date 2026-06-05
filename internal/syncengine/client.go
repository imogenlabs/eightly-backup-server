// Package syncengine pulls snapshots and chunks from a remote Eight.ly Backup
// Server into a local datastore. The remote's existing reader + datastore APIs
// are the sync protocol; auth is a bearer API token and the TLS connection is
// pinned to the remote's certificate fingerprint (TOFU).
package syncengine

import (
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

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// Group is a remote backup group (a {type}/{id} pair).
type Group struct {
	BackupType string `json:"backup_type"`
	BackupID   string `json:"backup_id"`
}

// Client is an authenticated, fingerprint-pinned HTTP client for one remote EBS.
type Client struct {
	baseURL string
	token   string
	http    *http.Client

	// bytesPerSec caps download throughput for this client (0 = unlimited).
	// bwRead/bwStart are the shared running total used by the throttle.
	bytesPerSec int64
	bwRead      *int64
	bwStart     time.Time

	// Fingerprint is the lowercase hex SHA256 of the remote's leaf certificate,
	// observed on the first connection (useful for TOFU enrollment).
	Fingerprint string
}

// NewClient builds a client for https://host[:port]. If pinned is non-empty the
// remote's certificate fingerprint must match it; otherwise the fingerprint is
// recorded (TOFU) for the caller to persist. rateBytesPerSec caps download
// throughput across the whole run (0 = unlimited).
func NewClient(host string, port int, token, pinned string, rateBytesPerSec int64) *Client {
	base := "https://" + host
	if port != 0 && port != 443 {
		base = fmt.Sprintf("https://%s:%d", host, port)
	}
	c := &Client{baseURL: strings.TrimRight(base, "/"), token: token, bytesPerSec: rateBytesPerSec, bwRead: new(int64), bwStart: time.Now()}
	wantPin := normalizeFingerprint(pinned)
	tlsCfg := &tls.Config{
		// We verify the peer ourselves via fingerprint pinning, so the default
		// CA/hostname chain check is intentionally bypassed.
		InsecureSkipVerify: true, //nolint:gosec // pinned below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("remote presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			fp := hex.EncodeToString(sum[:])
			c.Fingerprint = fp
			if wantPin != "" && wantPin != fp {
				return fmt.Errorf("TLS fingerprint mismatch: remote presented %s but the pinned fingerprint is %s — refusing to connect", fp, wantPin)
			}
			return nil
		},
	}
	c.http = &http.Client{
		Timeout:   2 * time.Hour, // a full sync can be long; per-call context is not threaded here
		Transport: &http.Transport{TLSClientConfig: tlsCfg, ResponseHeaderTimeout: 60 * time.Second},
	}
	return c
}

func normalizeFingerprint(fp string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
}

// throttle wraps a response body with the run-wide bandwidth limiter when one
// is configured, so large chunk/file transfers honor the per-job cap.
func (c *Client) throttle(r io.Reader) io.Reader {
	if c.bytesPerSec <= 0 {
		return r
	}
	return &throttledReader{r: r, bytesPerSec: c.bytesPerSec, start: c.bwStart, read: c.bwRead, now: time.Now, sleep: time.Sleep}
}

func (c *Client) get(path string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to remote %s: %w", c.baseURL, err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, fmt.Errorf("remote rejected the API token (401 Unauthorized) — check the token and its permissions")
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("remote %s returned %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	return resp, nil
}

// decodeData unwraps the {success, data} envelope into out.
func (c *Client) getJSON(path string, out interface{}) error {
	resp, err := c.get(path)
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
		return fmt.Errorf("decode response from %s: %w", path, err)
	}
	if !env.Success {
		return fmt.Errorf("remote error on %s: %s", path, env.Error)
	}
	return json.Unmarshal(env.Data, out)
}

// ListGroups enumerates the remote datastore's backup groups.
func (c *Client) ListGroups(datastore string) ([]Group, error) {
	var groups []Group
	if err := c.getJSON("/api/datastores/"+url.PathEscape(datastore)+"/content", &groups); err != nil {
		return nil, err
	}
	return groups, nil
}

// ListSnapshots returns the timestamps of snapshots in a remote group.
func (c *Client) ListSnapshots(datastore, typ, id string) ([]string, error) {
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

// GetManifest fetches a snapshot's manifest.
func (c *Client) GetManifest(datastore, typ, id, ts string) (*bkp.Manifest, error) {
	var m bkp.Manifest
	p := fmt.Sprintf("/api/reader/%s/%s/%s/%s", url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts))
	if err := c.getJSON(p, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// GetFile downloads a raw snapshot file (an index or blob).
func (c *Client) GetFile(datastore, typ, id, ts, filename string) ([]byte, error) {
	p := fmt.Sprintf("/api/reader/%s/%s/%s/%s/%s", url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts), url.PathEscape(filename))
	resp, err := c.get(p)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(c.throttle(resp.Body))
}

// GetChunk downloads a chunk by digest. The reader returns decompressed
// plaintext, whose SHA256 equals the digest.
func (c *Client) GetChunk(datastore, digest string) ([]byte, error) {
	p := fmt.Sprintf("/api/reader/%s/chunk/%s", url.PathEscape(datastore), url.PathEscape(digest))
	resp, err := c.get(p)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(c.throttle(resp.Body))
}

// GetChunkRaw downloads a chunk's on-disk bytes verbatim (raw=1), used to copy
// encrypted chunks intact since they can't be decompressed.
func (c *Client) GetChunkRaw(datastore, digest string) ([]byte, error) {
	p := fmt.Sprintf("/api/reader/%s/chunk/%s?raw=1", url.PathEscape(datastore), url.PathEscape(digest))
	resp, err := c.get(p)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(c.throttle(resp.Body))
}
