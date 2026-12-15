package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// maxManifestRecordBytes bounds any single JSON field, file entry, or
// inter-token whitespace run read while streaming a manifest response. It
// protects the agent against a hostile server sending an unbounded single
// record without capping the total number of files in a legitimate backup.
const maxManifestRecordBytes int64 = 1 << 20 // 1 MiB per record

type resettableLimitReader struct {
	r     io.Reader
	left  int64
	limit int64
	what  string
	err   error
}

func newResettableLimitReader(r io.Reader, limit int64, what string) *resettableLimitReader {
	return &resettableLimitReader{r: r, left: limit, limit: limit, what: what}
}

func (l *resettableLimitReader) Reset() {
	if l.err == nil {
		l.left = l.limit
	}
}

func (l *resettableLimitReader) Read(p []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	if l.left <= 0 {
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			l.err = fmt.Errorf("%w: %s exceeds maximum allowed size of %d bytes", errResponseTooLarge, l.what, l.limit)
			return 0, l.err
		}
		if err != nil {
			if err != io.EOF {
				l.err = err
			}
			return 0, err
		}
		return 0, nil
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	if err != nil && err != io.EOF {
		l.err = err
	}
	return n, err
}

// StreamManifest fetches a snapshot manifest from the server and streams its
// files array one ManifestFile at a time to onFile (when non-nil), returning
// the Manifest metadata with Files left empty. Each single JSON field and file
// entry is bounded at maxManifestRecordBytes, with no cap on total file count
// or total response bytes.
func (c *client) StreamManifest(datastore, typ, id, ts string, onFile func(chunkfmt.ManifestFile) error) (*chunkfmt.Manifest, error) {
	p := fmt.Sprintf("/api/reader/%s/%s/%s/%s",
		url.PathEscape(datastore), url.PathEscape(typ), url.PathEscape(id), url.PathEscape(ts))
	req, _ := http.NewRequest(http.MethodGet, c.baseURL+p, nil)
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return decodeManifestEnvelopeStream(resp.Body, p, onFile)
}

// decodeManifestEnvelopeStream decodes {"success":bool,"data":{...},"error":string}
// from r with per-record bounding so neither total size nor file count is capped.
func decodeManifestEnvelopeStream(r io.Reader, path string, onFile func(chunkfmt.ManifestFile) error) (*chunkfmt.Manifest, error) {
	lr := newResettableLimitReader(r, maxManifestRecordBytes, path)
	dec := json.NewDecoder(lr)

	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("parse %s: expected JSON object", path)
	}

	var (
		hasSuccess bool
		success    bool
		errMsg     string
		hasData    bool
		dataNull   bool
		manifest   chunkfmt.Manifest
	)

	seenKeys := map[string]struct{}{}
	for {
		lr.Reset()
		if !dec.More() {
			break
		}
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, fmt.Errorf("parse %s: expected object key", path)
		}
		if _, dup := seenKeys[key]; dup {
			return nil, fmt.Errorf("parse %s: duplicate JSON key %q", path, key)
		}
		if len(seenKeys) >= 64 {
			return nil, fmt.Errorf("parse %s: too many envelope JSON keys", path)
		}
		seenKeys[key] = struct{}{}
		lr.Reset()
		switch key {
		case "success":
			hasSuccess = true
			if err := dec.Decode(&success); err != nil {
				return nil, err
			}
		case "error":
			if err := dec.Decode(&errMsg); err != nil {
				return nil, err
			}
		case "data":
			hasData = true
			var isNull bool
			isNull, err = decodeManifestObjectStream(dec, lr, path, &manifest, onFile)
			if err != nil {
				return nil, err
			}
			dataNull = isNull
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, err
			}
		}
	}
	lr.Reset()
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, err
	}
	lr.Reset()
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("parse %s: unexpected trailing token %v", path, tok)
		}
		return nil, err
	}
	if !hasSuccess || !success {
		return nil, fmt.Errorf("server error on %s: %s", path, errMsg)
	}
	if !hasData {
		return nil, fmt.Errorf("parse %s: missing data field", path)
	}
	if dataNull {
		return nil, errors.New("manifest data is null")
	}
	return &manifest, nil
}

// decodeManifestStream reads a raw index.json object (without the API envelope)
// from r with per-record bounding, streaming each ManifestFile to onFile.
func decodeManifestStream(r io.Reader, what string, onFile func(chunkfmt.ManifestFile) error) (*chunkfmt.Manifest, error) {
	lr := newResettableLimitReader(r, maxManifestRecordBytes, what)
	dec := json.NewDecoder(lr)
	var m chunkfmt.Manifest
	isNull, err := decodeManifestObjectStream(dec, lr, what, &m, onFile)
	if err != nil {
		return nil, err
	}
	if isNull {
		return nil, errors.New("manifest data is null")
	}
	lr.Reset()
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("parse %s: unexpected trailing token %v", what, tok)
		}
		return nil, err
	}
	return &m, nil
}

func decodeManifestObjectStream(dec *json.Decoder, lr *resettableLimitReader, what string, m *chunkfmt.Manifest, onFile func(chunkfmt.ManifestFile) error) (bool, error) {
	lr.Reset()
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if tok == nil {
		return true, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false, fmt.Errorf("parse %s: expected manifest object", what)
	}

	seenKeys := map[string]struct{}{}
	for {
		lr.Reset()
		if !dec.More() {
			break
		}
		ktok, err := dec.Token()
		if err != nil {
			return false, err
		}
		key, ok := ktok.(string)
		if !ok {
			return false, fmt.Errorf("parse %s: expected manifest key", what)
		}
		if _, dup := seenKeys[key]; dup {
			return false, fmt.Errorf("parse %s: duplicate JSON key %q", what, key)
		}
		if len(seenKeys) >= 64 {
			return false, fmt.Errorf("parse %s: too many manifest JSON keys", what)
		}
		seenKeys[key] = struct{}{}
		lr.Reset()
		switch key {
		case "backup_type":
			if err := dec.Decode(&m.BackupType); err != nil {
				return false, err
			}
		case "backup_id":
			if err := dec.Decode(&m.BackupID); err != nil {
				return false, err
			}
		case "backup_time":
			var bt time.Time
			if err := dec.Decode(&bt); err != nil {
				return false, err
			}
			m.BackupTime = bt
		case "files":
			nonNullArray, err := decodeManifestFilesStream(dec, lr, what, onFile)
			if err != nil {
				return false, err
			}
			if nonNullArray {
				m.Files = []chunkfmt.ManifestFile{}
			}
		case "chunk_count":
			if err := dec.Decode(&m.ChunkCount); err != nil {
				return false, err
			}
		case "total_size":
			if err := dec.Decode(&m.TotalSize); err != nil {
				return false, err
			}
		case "created_at":
			var ct time.Time
			if err := dec.Decode(&ct); err != nil {
				return false, err
			}
			m.CreatedAt = ct
		case "signature":
			if err := dec.Decode(&m.Signature); err != nil {
				return false, err
			}
		case "key_fingerprint":
			if err := dec.Decode(&m.KeyFingerprint); err != nil {
				return false, err
			}
		case "encrypted":
			if err := dec.Decode(&m.Encrypted); err != nil {
				return false, err
			}
		case "path_format":
			if err := dec.Decode(&m.PathFormat); err != nil {
				return false, err
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return false, err
			}
		}
	}
	lr.Reset()
	_, err = dec.Token() // closing '}'
	return false, err
}

func decodeManifestFilesStream(dec *json.Decoder, lr *resettableLimitReader, what string, onFile func(chunkfmt.ManifestFile) error) (bool, error) {
	lr.Reset()
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if tok == nil {
		return false, nil // "files": null
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return false, fmt.Errorf("parse %s: expected files array", what)
	}
	for {
		lr.Reset()
		if !dec.More() {
			break
		}
		var mf chunkfmt.ManifestFile
		if err := dec.Decode(&mf); err != nil {
			return false, err
		}
		if onFile != nil {
			if err := onFile(mf); err != nil {
				return false, err
			}
		}
	}
	lr.Reset()
	_, err = dec.Token() // closing ']'
	return err == nil, err
}
