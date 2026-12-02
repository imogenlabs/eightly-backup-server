// Package syncengine pulls snapshots and chunks from a remote Eight.ly Backup
// Server into a local datastore. The remote's existing reader + datastore APIs
// are the sync protocol; auth is a bearer API token and the TLS connection is
// pinned to the remote's certificate fingerprint (TOFU).
package syncengine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/netguard"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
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
	// captured on a self-signed first connection (useful for TOFU enrollment).
	// It stays empty when the remote's cert validated against the trust store.
	Fingerprint string
}

// NewClient builds a client for https://host[:port]. If pinned is non-empty the
// remote's certificate fingerprint must match it; otherwise the fingerprint is
// recorded (TOFU) for the caller to persist. rateBytesPerSec caps download
// throughput across the whole run (0 = unlimited). allowPrivate opts out of the
// SSRF egress guard so a remote on a loopback/RFC1918/link-local address can be
// reached deliberately.
func NewClient(host string, port int, token, pinned string, rateBytesPerSec int64, allowPrivate bool) *Client {
	base := "https://" + host
	if port != 0 && port != 443 {
		base = fmt.Sprintf("https://%s:%d", host, port)
	}
	c := &Client{baseURL: strings.TrimRight(base, "/"), token: token, bytesPerSec: rateBytesPerSec, bwRead: new(int64), bwStart: time.Now()}
	// Genuine TOFU: when a pin is set it is enforced and a mismatch is fatal;
	// on a self-signed first contact the leaf fingerprint is captured and pinned
	// for the rest of this client's lifetime. Callers persist c.Fingerprint
	// durably after the run.
	tlsCfg, _ := tlspin.New(pinned, host, func(fp string) error {
		c.Fingerprint = fp
		return nil
	})
	c.http = &http.Client{
		// A remote that redirects is refused rather than followed: a redirect
		// could send backup contents to another host or over plain HTTP.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       2 * time.Hour, // a full sync can be long; per-call context is not threaded here
		Transport: &http.Transport{
			TLSClientConfig:       tlsCfg,
			ResponseHeaderTimeout: 60 * time.Second,
			DialContext:           netguard.Dialer(allowPrivate),
		},
	}
	return c
}

// RepairSource adapts the client to backup.RepairSource for self-healing verify:
// it fetches a chunk's plain contents from remoteDatastore on the remote (the
// remote checks them against the digest; verify checks them again).
func (c *Client) RepairSource(remoteDatastore string) bkp.RepairSource {
	return &repairSource{client: c, ds: remoteDatastore}
}

type repairSource struct {
	client *Client
	ds     string
}

func (r *repairSource) FetchChunk(digest string) ([]byte, error) {
	return r.client.GetChunk(r.ds, digest)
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
func (c *Client) GetManifest(datastore, typ, id, ts string) (*chunkfmt.Manifest, error) {
	var m chunkfmt.Manifest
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
	return readCapped(c.throttle(resp.Body), maxFileBytes)
}

// Caps on what a remote may send: the largest index or blob a backup stores,
// and the largest chunk.
const (
	maxFileBytes  = 128 << 20
	maxChunkBytes = chunkfmt.MaxDecompressedChunkSize
)

// readCapped reads r to the end, failing if it holds more than limit bytes.
func readCapped(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("the remote sent more than %d bytes", limit)
	}
	return data, nil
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
	return readCapped(c.throttle(resp.Body), maxChunkBytes)
}

// --- push: upload to a remote via its backup/session API ---

func (c *Client) post(path string, body io.Reader, contentType string, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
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
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("remote %s returned %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (c *Client) postJSON(path string, reqBody, out interface{}) error {
	buf, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	resp, err := c.post(path, bytes.NewReader(buf), "application/json", nil)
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
		return fmt.Errorf("decode response from %s: %w", path, err)
	}
	if !env.Success {
		return fmt.Errorf("remote error on %s: %s", path, env.Error)
	}
	return json.Unmarshal(env.Data, out)
}

// CreateSession opens a backup session on the remote and returns its ID.
// pathFormat is how the snapshot's index names encode file paths (0 = the
// original scheme, sent as nothing). A remote that does not echo a non-zero
// format back would write a manifest that restores to the wrong names, so the
// session is cancelled and the snapshot fails instead.
func (c *Client) CreateSession(datastore, typ, id, backupTime string, pathFormat int) (string, error) {
	var out struct {
		ID         string `json:"id"`
		PathFormat int    `json:"path_format"`
	}
	body := map[string]interface{}{"store": datastore, "backup_type": typ, "backup_id": id, "backup_time": backupTime}
	if pathFormat != 0 {
		body["path_format"] = pathFormat
	}
	if err := c.postJSON("/api/backup", body, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", fmt.Errorf("remote returned an empty session id")
	}
	if pathFormat != 0 && out.PathFormat != pathFormat {
		_ = c.CancelSession(out.ID)
		return "", fmt.Errorf("the receiving server is too old to keep this backup's file names; upgrade it first")
	}
	return out.ID, nil
}

// CheckChunks asks the remote which of digests it is missing.
func (c *Client) CheckChunks(sessionID string, digests []string) ([]string, error) {
	var out struct {
		Missing []string `json:"missing"`
	}
	if err := c.postJSON("/api/backup/"+url.PathEscape(sessionID)+"/check-chunks", map[string]interface{}{"digests": digests}, &out); err != nil {
		return nil, err
	}
	return out.Missing, nil
}

// UploadChunk uploads zstd-compressed chunk plaintext under its digest. The
// remote decompresses it and checks the digest before storing.
func (c *Client) UploadChunk(sessionID, digest string, data []byte) error {
	resp, err := c.post("/api/backup/"+url.PathEscape(sessionID)+"/chunk",
		c.throttle(bytes.NewReader(data)), "application/octet-stream",
		map[string]string{"X-Chunk-Digest": digest, "X-Chunk-Mode": "compressed"})
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// UploadFile uploads an index or blob file. action is fixed-index, dynamic-index or blob.
func (c *Client) UploadFile(sessionID, action, filename string, data []byte) error {
	p := fmt.Sprintf("/api/backup/%s/%s?filename=%s", url.PathEscape(sessionID), action, url.QueryEscape(filename))
	resp, err := c.post(p, c.throttle(bytes.NewReader(data)), "application/octet-stream", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// FinishSession finalizes the remote snapshot (builds its manifest).
func (c *Client) FinishSession(sessionID string) error {
	resp, err := c.post("/api/backup/"+url.PathEscape(sessionID)+"/finish", nil, "", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// CancelSession removes a half-written remote snapshot.
func (c *Client) CancelSession(sessionID string) error {
	req, err := http.NewRequest(http.MethodDelete, c.baseURL+"/api/backup/"+url.PathEscape(sessionID), nil)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
