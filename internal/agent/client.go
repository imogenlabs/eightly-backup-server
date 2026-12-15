package agent

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/netguard"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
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
	initErr     error
}

func newClient(host string, port int, token, pinned string, allowPrivate bool) *client {
	host = strings.Trim(host, "[]")
	if port == 0 {
		port = 443
	}
	base := "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	c := &client{baseURL: base, token: token}
	path, err := pinPath(host, port)
	if err != nil {
		c.initErr = err
	} else {
		saved, err := readPin(path)
		if err != nil {
			c.initErr = pinError(path, err)
		}
		if saved != "" {
			if pinned != "" && tlspin.Normalize(pinned) != saved {
				c.initErr = pinError(path, fmt.Errorf("TLS fingerprint mismatch between -fingerprint and saved pin"))
			}
			pinned = saved
		}
	}
	tlsCfg, _ := tlspin.New(pinned, host, nil)
	verify := tlsCfg.VerifyConnection
	tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return pinError(path, err)
		}
		fp := tlspin.Fingerprint(cs.PeerCertificates[0].Raw)
		if err := storePin(path, fp); err != nil {
			return pinError(path, err)
		}
		c.Fingerprint = fp
		return nil
	}
	c.http = &http.Client{Timeout: 2 * time.Hour, Transport: &http.Transport{
		TLSClientConfig:       tlsCfg,
		ResponseHeaderTimeout: 60 * time.Second,
		DialContext:           netguard.Dialer(allowPrivate),
	}}
	return c
}

type httpStatusError struct {
	StatusCode int
	Path       string
	Status     string
	Body       string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("%s returned %s: %s", e.Path, e.Status, e.Body)
}

var errResponseTooLarge = errors.New("response exceeds maximum allowed size")

func (c *client) do(req *http.Request) (*http.Response, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, http.ErrSchemeMismatch) {
			return nil, fmt.Errorf("connect to %s: this port answers plain HTTP; enable HTTPS on the backup server and try -port 8007 when connecting directly: %w", c.baseURL, err)
		}
		if _, ok := errors.AsType[*net.OpError](err); ok {
			return nil, fmt.Errorf("connect to %s: check the server address and HTTPS listener; try -port 8007 when connecting directly: %w", c.baseURL, err)
		}
		return nil, fmt.Errorf("connect to %s: %w", c.baseURL, err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, fmt.Errorf("server rejected the API token (401)")
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, &httpStatusError{
			StatusCode: resp.StatusCode,
			Path:       req.URL.Path,
			Status:     resp.Status,
			Body:       strings.TrimSpace(string(b)),
		}
	}
	return resp, nil
}

// maxJSONResponseBytes caps any JSON reply from the server. A normal backup's
// file list has one entry per file, so it is sized like the sealed archive
// cap (1 GiB), not like a sealed backup's small index (16 MiB).
const maxJSONResponseBytes int64 = 1 << 30

// jsonResponseCap is maxJSONResponseBytes; tests lower it.
var jsonResponseCap = maxJSONResponseBytes

func (c *client) getJSON(path string, out interface{}) error {
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := readAllCapped(resp.Body, jsonResponseCap, path)
	if err != nil {
		return err
	}
	var env struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
		Error   string          `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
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

// CreateSession opens a backup session. pathFormat is declared so the server
// stamps it on the manifest; a server too old to know it does not echo it back,
// and the run stops rather than write a backup that would restore to the wrong
// paths.
func (c *client) CreateSession(datastore, typ, id, backupTime string, pathFormat int) (string, error) {
	var out struct {
		ID         string `json:"id"`
		PathFormat int    `json:"path_format"`
	}
	body := map[string]interface{}{"store": datastore, "backup_type": typ, "backup_id": id, "backup_time": backupTime, "path_format": pathFormat}
	if err := c.postJSON("/api/backup", body, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", fmt.Errorf("server returned empty session id")
	}
	if out.PathFormat != pathFormat {
		_ = c.CancelSession(out.ID)
		if chunkfmt.IsSealedPathFormat(pathFormat) {
			return "", fmt.Errorf("this server does not support sealed backups; upgrade it before backing up")
		}
		return "", fmt.Errorf("this server is too old to keep file paths exactly; upgrade it before backing up")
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
	return c.uploadChunkMode(sessionID, digest, "compressed", data)
}

func (c *client) UploadChunkPlain(sessionID, digest string, data []byte) error {
	return c.uploadChunkMode(sessionID, digest, "plain", data)
}

func (c *client) uploadChunkMode(sessionID, digest, mode string, data []byte) error {
	req, _ := http.NewRequest(http.MethodPost, c.baseURL+"/api/backup/"+url.PathEscape(sessionID)+"/chunk", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Chunk-Digest", digest)
	req.Header.Set("X-Chunk-Mode", mode)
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

// maxBufferedManifestBytes caps total estimated RAM buffered when a caller
// materializes Manifest.Files via GetManifest (matching maxJSONResponseBytes).
// Package var so tests can shrink it without allocating 1 GiB.
var maxBufferedManifestBytes int64 = maxJSONResponseBytes

func manifestFileMemBytes(mf chunkfmt.ManifestFile) int64 {
	return int64(len(mf.Filename)) + int64(len(mf.CSum)) + 80
}

func (c *client) GetManifest(datastore, typ, id, ts string) (*chunkfmt.Manifest, error) {
	var files []chunkfmt.ManifestFile
	var buffered int64
	m, err := c.StreamManifest(datastore, typ, id, ts, func(mf chunkfmt.ManifestFile) error {
		buffered += manifestFileMemBytes(mf)
		if buffered > maxBufferedManifestBytes {
			return fmt.Errorf("%w: manifest file list exceeds maximum allowed size of %d bytes", errResponseTooLarge, maxBufferedManifestBytes)
		}
		files = append(files, mf)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) > 0 {
		m.Files = files
	}
	return m, nil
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

func (c *client) GetFileCapped(datastore, typ, id, ts, filename string, maxBytes int64) ([]byte, error) {
	p := fmt.Sprintf("/api/reader/%s/%s/%s/%s/%s", url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts), url.PathEscape(filename))
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+p, nil)
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return readAllCapped(resp.Body, maxBytes, filename)
}

// GetFileStream opens a streaming reader for a snapshot file without buffering
// the entire response in memory. Callers must close the returned ReadCloser.
func (c *client) GetFileStream(datastore, typ, id, ts, filename string) (io.ReadCloser, error) {
	p := fmt.Sprintf("/api/reader/%s/%s/%s/%s/%s", url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts), url.PathEscape(filename))
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+p, nil)
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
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

func (c *client) GetChunkCapped(datastore, digest string, maxBytes int64) ([]byte, error) {
	p := fmt.Sprintf("/api/reader/%s/chunk/%s", url.PathEscape(datastore), url.PathEscape(digest))
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+p, nil)
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return readAllCapped(resp.Body, maxBytes, "piece")
}

func readAllCapped(r io.Reader, maxBytes int64, what string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds maximum allowed size of %d bytes", errResponseTooLarge, what, maxBytes)
	}
	return data, nil
}

// CheckReport is the JSON payload sent to POST /api/checks/... after an agent
// recovery check finishes.
type CheckReport struct {
	ManifestSHA256 string     `json:"manifest_sha256"`
	Kind           string     `json:"kind"`
	ClaimedAt      *time.Time `json:"claimed_at,omitempty"`
	FilesChecked   int64      `json:"files_checked"`
	FilesTotal     int64      `json:"files_total"`
	Sample         bool       `json:"sample"`
	BytesChecked   int64      `json:"bytes_checked"`
	DurationMS     int64      `json:"duration_ms"`
	Outcome        string     `json:"outcome"`
	FailedPaths    []string   `json:"failed_paths,omitempty"`
	FailedCount    int64      `json:"failed_count"`
	LeftOffCount   int64      `json:"left_off_count"`
	Summary        string     `json:"summary,omitempty"`
	KeyUsed        string     `json:"key_used,omitempty"`
	// KeyProof is chunkfmt.CheckReportProof made with the recovery key, so the
	// server can tell the check really ran with the key.
	KeyProof string `json:"key_proof,omitempty"`
	// SealProof is base64(chunkfmt.SignSealedCheckReport) for a sealed backup.
	SealProof string `json:"seal_proof,omitempty"`
}

// ReportCheck posts one recovery check record for a snapshot to the server.
func (c *client) ReportCheck(datastore, typ, id, ts string, report CheckReport) error {
	p := fmt.Sprintf("/api/checks/%s/%s/%s/%s",
		url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts))
	var out struct {
		Recorded bool `json:"recorded"`
	}
	return c.postJSON(p, report, &out)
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
