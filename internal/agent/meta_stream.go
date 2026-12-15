package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// maxMetaPartDownload caps any single downloaded ebs-meta-NNNN.blob part from
// the server (matching the server's 128 MiB per-blob limit). Package var so
// tests can shrink it without allocating 128 MiB.
var maxMetaPartDownload int64 = 128 << 20

// metaStreamWriter writes zstd-compressed JSON-line metadata directly into
// fixed-size parts (metaPartSize) and emits each finished part via emitPart.
// Peak memory stays bounded to one part buffer plus the zstd encoder regardless
// of how many entries or parts are written.
type metaStreamWriter struct {
	emit    func(partIdx int, partData []byte) error
	partIdx int
	partBuf []byte
	zw      *zstd.Encoder
	lineBuf bytes.Buffer
	enc     *json.Encoder
	closed  bool
}

type partSink struct {
	w *metaStreamWriter
}

func (s partSink) Write(p []byte) (int, error) {
	w := s.w
	total := 0
	for len(p) > 0 {
		space := metaPartSize - len(w.partBuf)
		if space <= 0 {
			if err := w.flushPart(); err != nil {
				return total, err
			}
			space = metaPartSize
		}
		n := len(p)
		if n > space {
			n = space
		}
		w.partBuf = append(w.partBuf, p[:n]...)
		p = p[n:]
		total += n
		if len(w.partBuf) >= metaPartSize {
			if err := w.flushPart(); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (w *metaStreamWriter) flushPart() error {
	if len(w.partBuf) == 0 {
		return nil
	}
	err := w.emit(w.partIdx, w.partBuf)
	w.partIdx++
	w.partBuf = w.partBuf[:0]
	return err
}

func newMetaStreamWriter(h metaHeader, emit func(partIdx int, partData []byte) error) (*metaStreamWriter, error) {
	if emit == nil {
		return nil, errors.New("metadata part emitter is nil")
	}
	h.V = metaVersion
	w := &metaStreamWriter{
		emit: emit,
	}
	zw, err := zstd.NewWriter(partSink{w: w},
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		return nil, err
	}
	w.zw = zw
	w.enc = json.NewEncoder(&w.lineBuf)

	w.lineBuf.Reset()
	if err := w.enc.Encode(h); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if w.lineBuf.Len() > maxMetaLine {
		_ = zw.Close()
		return nil, errMetaTooLarge
	}
	if _, err := w.zw.Write(w.lineBuf.Bytes()); err != nil {
		_ = zw.Close()
		return nil, err
	}
	return w, nil
}

func (w *metaStreamWriter) WriteEntry(e metaEntry) error {
	if w.closed {
		return errors.New("metadata stream writer is closed")
	}
	w.lineBuf.Reset()
	if err := w.enc.Encode(e.toWire()); err != nil {
		return err
	}
	if w.lineBuf.Len() > maxMetaLine {
		return errMetaTooLarge
	}
	_, err := w.zw.Write(w.lineBuf.Bytes())
	return err
}

func (w *metaStreamWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.zw.Close(); err != nil {
		return err
	}
	return w.flushPart()
}

// decodeMetaStream reads compressed JSON-line metadata from r, validating each
// entry and passing it to onEntry without holding the entire list in memory.
// Each single JSON line is still capped at maxMetaLine (8 MiB) and the zstd
// decoder is capped at 64 MiB.
func decodeMetaStream(r io.Reader, onEntry func(metaEntry) error) (metaHeader, error) {
	return decodeMetaStreamForOS(r, runtime.GOOS, onEntry)
}

func decodeMetaStreamForOS(r io.Reader, goos string, onEntry func(metaEntry) error) (metaHeader, error) {
	var h metaHeader
	zr, err := zstd.NewReader(r,
		zstd.WithDecoderMaxMemory(64<<20),
		zstd.WithDecoderConcurrency(1),
	)
	if err != nil {
		return h, err
	}
	defer zr.Close()

	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64<<10), maxMetaLine)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			if errors.Is(err, bufio.ErrTooLong) {
				return h, errMetaTooLarge
			}
			return h, err
		}
		return h, errors.New("empty")
	}
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
		return h, fmt.Errorf("header: %w", err)
	}
	if h.V != metaVersion {
		return h, fmt.Errorf("version %d is newer than this agent understands", h.V)
	}

	for sc.Scan() {
		var e metaEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return h, err
		}
		e = e.fromWire()
		e.filterWinFields()
		if err := checkMetaEntryForOS(e, goos); err != nil {
			if e.Kind == kindLink && goos == "windows" {
				h.SkippedLinks++
				h.SkippedLinkPaths = append(h.SkippedLinkPaths, e.Path)
				continue
			}
			return h, err
		}
		if onEntry != nil {
			if err := onEntry(e); err != nil {
				return h, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return h, errMetaTooLarge
		}
		return h, err
	}
	return h, nil
}

// metaPartStreamReader lazily downloads and SHA-256-verifies metadata parts
// 0..len(parts)-1 one at a time, capping each single part at
// maxMetaPartDownload so memory stays bounded to one part.
type metaPartStreamReader struct {
	parts []chunkfmt.ManifestFile
	fetch func(filename string) ([]byte, error)
	next  int
	buf   []byte
}

func newMetaPartStreamReader(parts map[int]chunkfmt.ManifestFile, fetch func(filename string) ([]byte, error)) (*metaPartStreamReader, error) {
	if fetch == nil {
		return nil, errors.New("metadata part fetcher is nil")
	}
	ordered := make([]chunkfmt.ManifestFile, len(parts))
	for i := 0; i < len(parts); i++ {
		mf, ok := parts[i]
		if !ok {
			return nil, fmt.Errorf("part %d of %d is missing", i+1, len(parts))
		}
		ordered[i] = mf
	}
	return &metaPartStreamReader{
		parts: ordered,
		fetch: fetch,
	}, nil
}

func (r *metaPartStreamReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.next >= len(r.parts) {
			return 0, io.EOF
		}
		mf := r.parts[r.next]
		if mf.Size > maxMetaPartDownload {
			return 0, fmt.Errorf("%w: %s declares %d bytes, limit is %d", errResponseTooLarge, mf.Filename, mf.Size, maxMetaPartDownload)
		}
		data, err := r.fetch(mf.Filename)
		if err != nil {
			return 0, fmt.Errorf("download %s: %w", mf.Filename, err)
		}
		if int64(len(data)) > maxMetaPartDownload {
			return 0, fmt.Errorf("%w: %s exceeds maximum allowed size of %d bytes", errResponseTooLarge, mf.Filename, maxMetaPartDownload)
		}
		sum := sha256.Sum256(data)
		if mf.CSum == "" || !strings.EqualFold(hex.EncodeToString(sum[:]), mf.CSum) {
			return 0, fmt.Errorf("%s does not match the backup's list of files", mf.Filename)
		}
		r.next++
		r.buf = data
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}
