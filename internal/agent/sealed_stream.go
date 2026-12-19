package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

var sealedStreamMagic = [8]byte{'E', 'B', 'S', 'S', 'E', 'A', 'L', '2'}

const (
	sealedStreamVersion = 2

	sealedRecHeader  byte = 1
	sealedRecPiece   byte = 2
	sealedRecFile    byte = 3
	sealedRecMeta    byte = 4
	sealedRecTrailer byte = 5

	// Strict per-record caps enforced before any allocation (AC6).
	maxSealedStreamHeader     = 64 << 10  // 64 KiB
	maxSealedPathBytes        = 1 << 20   // 1 MiB
	maxSealedDidxPartDownload = 128 << 20 // 128 MiB per individual .didx part
)

// maxSealedDidxEntriesPerPart caps entries per seal\pieces-NNNN.didx part
// (~60 MiB at 40 bytes/entry, well below the server's 128 MiB upload limit).
// Package var so tests can lower it to exercise multi-part piece lists.
var maxSealedDidxEntriesPerPart = 1_500_000

type sealedStreamHeader struct {
	Version    int        `json:"version"`
	GOOS       string     `json:"goos"`
	BackupType string     `json:"backup_type"`
	BackupID   string     `json:"backup_id"`
	BackupTime string     `json:"backup_time"`
	MetaHeader metaHeader `json:"meta_header"`
}

type sealedStreamSummary struct {
	Header     sealedStreamHeader
	PieceCount int64
	FileCount  int64
	MetaCount  int64
	TotalBytes int64
}

type sealedStreamCallbacks struct {
	OnHeader      func(hdr sealedStreamHeader) error
	OnPiece       func(idx int64, digest [32]byte, size int64, endOff int64) error
	OnFile        func(idx int64, path string, size int64, sha256Sum [32]byte, startOff int64) error
	OnMeta        func(e metaEntry) error
	OnSkippedLink func(path string) error
}

// ---------------------------------------------------------------------------
// Streaming binary record writer (EBSSEAL2)
// ---------------------------------------------------------------------------

type sealedStreamWriter struct {
	bw         *bufio.Writer
	stage      byte // 0=init, 1=header written, 2=pieces, 3=files, 4=meta, 5=closed
	pieceCount int64
	fileCount  int64
	metaCount  int64
	pieceSum   int64
	fileSum    int64
	pieceBuf   [41]byte
	fileHdr    [5]byte
	fileTail   [40]byte
	metaHdr    [5]byte
	metaBuf    bytes.Buffer
}

func newSealedStreamWriter(w io.Writer) *sealedStreamWriter {
	return &sealedStreamWriter{bw: bufio.NewWriterSize(w, 64<<10)}
}

func (w *sealedStreamWriter) WriteHeader(h sealedStreamHeader) error {
	if w.stage != 0 {
		return errors.New("sealed stream header already written")
	}
	if h.Version == 0 {
		h.Version = sealedStreamVersion
	}
	if h.Version != sealedStreamVersion {
		return fmt.Errorf("unsupported sealed stream version %d", h.Version)
	}
	if h.MetaHeader.V == 0 {
		h.MetaHeader.V = metaVersion
	}
	raw, err := json.Marshal(&h)
	if err != nil {
		return err
	}
	if len(raw) > maxSealedStreamHeader {
		return fmt.Errorf("sealed stream header %d bytes exceeds limit %d", len(raw), maxSealedStreamHeader)
	}
	if _, err := w.bw.Write(sealedStreamMagic[:]); err != nil {
		return err
	}
	var hdr [5]byte
	hdr[0] = sealedRecHeader
	binary.LittleEndian.PutUint32(hdr[1:5], uint32(len(raw)))
	if _, err := w.bw.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.bw.Write(raw); err != nil {
		return err
	}
	w.stage = 1
	return nil
}

func (w *sealedStreamWriter) WritePiece(digest [32]byte, plainSize int64) error {
	if w.stage < 1 || w.stage > 2 {
		return errors.New("piece record out of order in sealed stream")
	}
	if plainSize < 1 || plainSize > int64(chunkfmt.MaxSealedPiecePlaintext) {
		return fmt.Errorf("sealed piece size %d outside allowed range 1..%d", plainSize, chunkfmt.MaxSealedPiecePlaintext)
	}
	nextSum, ok := addInt64Checked(w.pieceSum, plainSize)
	if !ok {
		return errors.New("sealed stream piece sizes overflow int64")
	}
	w.stage = 2
	w.pieceBuf[0] = sealedRecPiece
	copy(w.pieceBuf[1:33], digest[:])
	binary.LittleEndian.PutUint64(w.pieceBuf[33:41], uint64(plainSize))
	if _, err := w.bw.Write(w.pieceBuf[:]); err != nil {
		return err
	}
	w.pieceSum = nextSum
	w.pieceCount++
	return nil
}

func (w *sealedStreamWriter) WriteFile(p string, size int64, sum [32]byte) error {
	if w.stage < 1 || w.stage > 3 {
		return errors.New("file record out of order in sealed stream")
	}
	if len(p) == 0 || len(p) > maxSealedPathBytes {
		return fmt.Errorf("sealed file path length %d outside allowed range 1..%d", len(p), maxSealedPathBytes)
	}
	if size < 0 {
		return fmt.Errorf("sealed file %q has negative size %d", p, size)
	}
	nextSum, ok := addInt64Checked(w.fileSum, size)
	if !ok {
		return errors.New("sealed stream file sizes overflow int64")
	}
	w.stage = 3
	w.fileHdr[0] = sealedRecFile
	binary.LittleEndian.PutUint32(w.fileHdr[1:5], uint32(len(p)))
	if _, err := w.bw.Write(w.fileHdr[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(w.bw, p); err != nil {
		return err
	}
	binary.LittleEndian.PutUint64(w.fileTail[0:8], uint64(size))
	copy(w.fileTail[8:40], sum[:])
	if _, err := w.bw.Write(w.fileTail[:]); err != nil {
		return err
	}
	w.fileSum = nextSum
	w.fileCount++
	return nil
}

func (w *sealedStreamWriter) WriteMeta(e metaEntry) error {
	if w.stage < 1 || w.stage > 4 {
		return errors.New("metadata record out of order in sealed stream")
	}
	w.metaBuf.Reset()
	if err := json.NewEncoder(&w.metaBuf).Encode(e.toWire()); err != nil {
		return err
	}
	raw := bytes.TrimSuffix(w.metaBuf.Bytes(), []byte("\n"))
	if len(raw) == 0 || len(raw) > maxMetaLine {
		return errMetaTooLarge
	}
	w.stage = 4
	w.metaHdr[0] = sealedRecMeta
	binary.LittleEndian.PutUint32(w.metaHdr[1:5], uint32(len(raw)))
	if _, err := w.bw.Write(w.metaHdr[:]); err != nil {
		return err
	}
	if _, err := w.bw.Write(raw); err != nil {
		return err
	}
	w.metaCount++
	return nil
}

func (w *sealedStreamWriter) Close() error {
	if w.stage == 5 {
		return nil
	}
	if w.stage < 1 {
		return errors.New("sealed stream missing header")
	}
	if w.fileSum != w.pieceSum {
		return fmt.Errorf("sealed stream size mismatch: files sum to %d bytes, pieces sum to %d bytes", w.fileSum, w.pieceSum)
	}
	var tr [33]byte
	tr[0] = sealedRecTrailer
	binary.LittleEndian.PutUint64(tr[1:9], uint64(w.pieceCount))
	binary.LittleEndian.PutUint64(tr[9:17], uint64(w.fileCount))
	binary.LittleEndian.PutUint64(tr[17:25], uint64(w.metaCount))
	binary.LittleEndian.PutUint64(tr[25:33], uint64(w.fileSum))
	if _, err := w.bw.Write(tr[:]); err != nil {
		return err
	}
	w.stage = 5
	return w.bw.Flush()
}

// ---------------------------------------------------------------------------
// Streaming binary record reader (EBSSEAL2)
// ---------------------------------------------------------------------------

type sealedStreamReader struct {
	br   *bufio.Reader
	goos string
}

func newSealedStreamReader(r io.Reader) *sealedStreamReader {
	return &sealedStreamReader{br: bufio.NewReaderSize(r, 64<<10), goos: runtime.GOOS}
}

func (r *sealedStreamReader) ReadAll(backupType, backupID, backupTime string, cb sealedStreamCallbacks) (*sealedStreamSummary, error) {
	var magic [8]byte
	if _, err := io.ReadFull(r.br, magic[:]); err != nil {
		return nil, fmt.Errorf("read sealed stream magic: %w", err)
	}
	if magic != sealedStreamMagic {
		return nil, errors.New("invalid sealed stream magic")
	}

	tag, err := r.br.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("read sealed stream header tag: %w", err)
	}
	if tag != sealedRecHeader {
		return nil, fmt.Errorf("expected sealed stream header record, got tag %d", tag)
	}
	var hdrLen uint32
	if err := binary.Read(r.br, binary.LittleEndian, &hdrLen); err != nil {
		return nil, fmt.Errorf("read sealed stream header length: %w", err)
	}
	if hdrLen == 0 || hdrLen > maxSealedStreamHeader {
		return nil, fmt.Errorf("sealed stream header length %d outside allowed range 1..%d", hdrLen, maxSealedStreamHeader)
	}
	hdrBuf := make([]byte, hdrLen)
	if _, err := io.ReadFull(r.br, hdrBuf); err != nil {
		return nil, fmt.Errorf("read sealed stream header: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(hdrBuf))
	dec.DisallowUnknownFields()
	var hdr sealedStreamHeader
	if err := dec.Decode(&hdr); err != nil {
		return nil, fmt.Errorf("parse sealed stream header: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("parse sealed stream header: unexpected trailing data")
	}
	if hdr.Version != sealedStreamVersion {
		return nil, fmt.Errorf("sealed archive version %d is not supported", hdr.Version)
	}
	if hdr.BackupType != backupType || hdr.BackupID != backupID || hdr.BackupTime != backupTime {
		return nil, fmt.Errorf("this sealed backup records itself as %s at %s (type %s)", hdr.BackupID, hdr.BackupTime, hdr.BackupType)
	}
	if hdr.MetaHeader.V != metaVersion {
		return nil, fmt.Errorf("metadata version %d is newer than this agent understands", hdr.MetaHeader.V)
	}
	if cb.OnHeader != nil {
		if err := cb.OnHeader(hdr); err != nil {
			return nil, err
		}
	}

	var (
		stage      byte = 1 // 1=after header, 2=pieces, 3=files, 4=meta
		pieceCount int64
		fileCount  int64
		metaCount  int64
		pieceSum   int64
		fileSum    int64
		pieceRaw   [40]byte
		fileTail   [40]byte
		lenBuf     [4]byte
		scratch    []byte
	)

	for {
		recTag, err := r.br.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("read sealed stream record tag: %w", err)
		}
		switch recTag {
		case sealedRecPiece:
			if stage > 2 {
				return nil, errors.New("sealed stream piece record appeared after file/meta section")
			}
			stage = 2
			if _, err := io.ReadFull(r.br, pieceRaw[:]); err != nil {
				return nil, fmt.Errorf("read sealed stream piece %d: %w", pieceCount, err)
			}
			var dig [32]byte
			copy(dig[:], pieceRaw[0:32])
			szU := binary.LittleEndian.Uint64(pieceRaw[32:40])
			if szU < 1 || szU > uint64(chunkfmt.MaxSealedPiecePlaintext) {
				return nil, fmt.Errorf("sealed archive piece %d size %d outside allowed range 1..%d", pieceCount, szU, chunkfmt.MaxSealedPiecePlaintext)
			}
			sz := int64(szU)
			nextSum, ok := addInt64Checked(pieceSum, sz)
			if !ok {
				return nil, errors.New("sealed archive piece sizes overflow int64")
			}
			pieceSum = nextSum
			if cb.OnPiece != nil {
				if err := cb.OnPiece(pieceCount, dig, sz, pieceSum); err != nil {
					return nil, err
				}
			}
			pieceCount++

		case sealedRecFile:
			if stage > 3 {
				return nil, errors.New("sealed stream file record appeared after metadata section")
			}
			stage = 3
			if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
				return nil, fmt.Errorf("read sealed stream file %d path length: %w", fileCount, err)
			}
			pLen := binary.LittleEndian.Uint32(lenBuf[:])
			if pLen == 0 || pLen > maxSealedPathBytes {
				return nil, fmt.Errorf("sealed archive file %d path length %d outside allowed range 1..%d", fileCount, pLen, maxSealedPathBytes)
			}
			if cap(scratch) < int(pLen) {
				scratch = make([]byte, pLen)
			}
			pBytes := scratch[:pLen]
			if _, err := io.ReadFull(r.br, pBytes); err != nil {
				return nil, fmt.Errorf("read sealed stream file %d path: %w", fileCount, err)
			}
			if _, err := io.ReadFull(r.br, fileTail[:]); err != nil {
				return nil, fmt.Errorf("read sealed stream file %d tail: %w", fileCount, err)
			}
			fPath := string(pBytes)
			if !validRestorePathForOS(fPath, r.goos) {
				return nil, fmt.Errorf("sealed archive file %d has unsafe path %q", fileCount, fPath)
			}
			szU := binary.LittleEndian.Uint64(fileTail[0:8])
			if szU > uint64(1<<63-1) {
				return nil, fmt.Errorf("sealed archive file %q size overflows int64", fPath)
			}
			sz := int64(szU)
			var fSum [32]byte
			copy(fSum[:], fileTail[8:40])
			startOff := fileSum
			nextSum, ok := addInt64Checked(fileSum, sz)
			if !ok {
				return nil, errors.New("sealed archive file sizes overflow int64")
			}
			fileSum = nextSum
			if cb.OnFile != nil {
				if err := cb.OnFile(fileCount, fPath, sz, fSum, startOff); err != nil {
					return nil, err
				}
			}
			fileCount++

		case sealedRecMeta:
			stage = 4
			if _, err := io.ReadFull(r.br, lenBuf[:]); err != nil {
				return nil, fmt.Errorf("read sealed stream metadata %d length: %w", metaCount, err)
			}
			mLen := binary.LittleEndian.Uint32(lenBuf[:])
			if mLen == 0 || mLen > maxMetaLine {
				return nil, fmt.Errorf("sealed archive metadata %d length %d outside allowed range 1..%d", metaCount, mLen, maxMetaLine)
			}
			if cap(scratch) < int(mLen) {
				scratch = make([]byte, mLen)
			}
			mBytes := scratch[:mLen]
			if _, err := io.ReadFull(r.br, mBytes); err != nil {
				return nil, fmt.Errorf("read sealed stream metadata %d: %w", metaCount, err)
			}
			var e metaEntry
			if err := json.Unmarshal(mBytes, &e); err != nil {
				return nil, fmt.Errorf("parse sealed archive metadata %d: %w", metaCount, err)
			}
			e = e.fromWire()
			e.filterWinFieldsForOS(r.goos)
			if err := checkMetaEntryForOS(e, r.goos); err != nil {
				if r.goos == "windows" && canSkipWindowsLink(e) {
					hdr.MetaHeader.SkippedLinks++
					if cb.OnSkippedLink != nil {
						if serr := cb.OnSkippedLink(e.Path); serr != nil {
							return nil, serr
						}
					} else if len(hdr.MetaHeader.SkippedLinkPaths) < MaxLeftOffPaths {
						hdr.MetaHeader.SkippedLinkPaths = append(hdr.MetaHeader.SkippedLinkPaths, e.Path)
					}
					metaCount++
					continue
				}
				return nil, fmt.Errorf("metadata entry %d: %w", metaCount, err)
			}
			if cb.OnMeta != nil {
				if err := cb.OnMeta(e); err != nil {
					return nil, err
				}
			}
			metaCount++

		case sealedRecTrailer:
			var tr [32]byte
			if _, err := io.ReadFull(r.br, tr[:]); err != nil {
				return nil, fmt.Errorf("read sealed stream trailer: %w", err)
			}
			wantPieces := binary.LittleEndian.Uint64(tr[0:8])
			wantFiles := binary.LittleEndian.Uint64(tr[8:16])
			wantMetas := binary.LittleEndian.Uint64(tr[16:24])
			wantBytes := binary.LittleEndian.Uint64(tr[24:32])

			if fileSum != pieceSum {
				return nil, fmt.Errorf("sealed archive size mismatch: files sum to %d bytes, pieces sum to %d bytes", fileSum, pieceSum)
			}
			if wantPieces != uint64(pieceCount) || wantFiles != uint64(fileCount) ||
				wantMetas != uint64(metaCount) || wantBytes != uint64(fileSum) {
				return nil, fmt.Errorf("sealed archive trailer mismatch: got (%d,%d,%d,%d), trailer claims (%d,%d,%d,%d)",
					pieceCount, fileCount, metaCount, fileSum, wantPieces, wantFiles, wantMetas, wantBytes)
			}
			// Must be at exact EOF after trailer.
			if _, err := r.br.ReadByte(); err != io.EOF {
				if err == nil {
					return nil, errors.New("parse sealed archive: unexpected trailing data after trailer")
				}
				return nil, fmt.Errorf("verify sealed stream EOF: %w", err)
			}
			return &sealedStreamSummary{
				Header:     hdr,
				PieceCount: pieceCount,
				FileCount:  fileCount,
				MetaCount:  metaCount,
				TotalBytes: fileSum,
			}, nil

		default:
			return nil, fmt.Errorf("unknown sealed stream record tag %d", recTag)
		}
	}
}

// ---------------------------------------------------------------------------
// On-disk seekable piece index (pieces.bin: 40 bytes per piece)
// ---------------------------------------------------------------------------

type streamPieceSlice struct {
	PieceID   string
	PieceSize int64
	From, To  int64
}

// sealedPieceIndexDisk stores (endOffset uint64, digest [32]byte) sequentially
// on disk (40 bytes per piece) so LookupRange resolves any file's pieces in
// O(log P) ReadAt calls with O(1) RAM.
type sealedPieceIndexDisk struct {
	f     *os.File
	bw    *bufio.Writer
	count int64
	raw   [40]byte
}

func newSealedPieceIndexDisk(tempDir string) (*sealedPieceIndexDisk, error) {
	f, err := os.CreateTemp(tempDir, "ebs-pieces-*.bin")
	if err != nil {
		return nil, err
	}
	return &sealedPieceIndexDisk{
		f:  f,
		bw: bufio.NewWriterSize(f, 64<<10),
	}, nil
}

func (d *sealedPieceIndexDisk) Append(endOff uint64, dig [32]byte) error {
	binary.LittleEndian.PutUint64(d.raw[0:8], endOff)
	copy(d.raw[8:40], dig[:])
	if _, err := d.bw.Write(d.raw[:]); err != nil {
		return err
	}
	d.count++
	return nil
}

func (d *sealedPieceIndexDisk) Flush() error {
	if d.bw == nil {
		return nil
	}
	return d.bw.Flush()
}

func (d *sealedPieceIndexDisk) readAt(idx int64) (endOff int64, dig [32]byte, err error) {
	var buf [40]byte
	if _, err := d.f.ReadAt(buf[:], idx*40); err != nil {
		return 0, dig, err
	}
	endOff = int64(binary.LittleEndian.Uint64(buf[0:8]))
	copy(dig[:], buf[8:40])
	return endOff, dig, nil
}

// ForEachInRange streams the ordered piece slices covering stream byte range
// [startOff, startOff+size) to fn in O(1) RAM and O(log P) seek time.
// Range/index errors are returned as sealedDataError; errors returned by fn
// are propagated unwrapped.
func (d *sealedPieceIndexDisk) ForEachInRange(startOff, size int64, fn func(streamPieceSlice) error) error {
	if startOff < 0 || size < 0 {
		return sealedDataError{fmt.Errorf("invalid sealed file range [%d, +%d)", startOff, size)}
	}
	if _, ok := addInt64Checked(startOff, size); !ok {
		return sealedDataError{errors.New("sealed file range overflows int64")}
	}
	if size == 0 {
		return nil
	}
	if d.count == 0 {
		return sealedDataError{errors.New("file extends past end of piece stream")}
	}
	// Binary search for the smallest idx whose endOff > startOff.
	lo, hi := int64(0), d.count
	for lo < hi {
		mid := lo + (hi-lo)/2
		endOff, _, err := d.readAt(mid)
		if err != nil {
			return err
		}
		if endOff <= startOff {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo >= d.count {
		return sealedDataError{errors.New("file extends past end of piece stream")}
	}

	var prevEnd int64
	if lo > 0 {
		var err error
		prevEnd, _, err = d.readAt(lo - 1)
		if err != nil {
			return err
		}
	}

	// Stream sequential 40-byte piece records in 4 KiB batches (100 pieces per ReadAt)
	// so multi-million-piece files stay strictly O(1) RAM and low-syscall.
	const batchPieces = 100
	var batchBuf [batchPieces * 40]byte
	var dig [32]byte
	curPos := startOff
	rem := size
	idx := lo
	for rem > 0 {
		if idx >= d.count {
			return sealedDataError{errors.New("file extends past end of piece stream")}
		}
		availPieces := d.count - idx
		if availPieces > batchPieces {
			availPieces = batchPieces
		}
		readBytes := int(availPieces) * 40
		if _, err := d.f.ReadAt(batchBuf[:readBytes], idx*40); err != nil {
			return err
		}
		for i := int64(0); i < availPieces && rem > 0; i++ {
			off := int(i) * 40
			endOff := int64(binary.LittleEndian.Uint64(batchBuf[off : off+8]))
			copy(dig[:], batchBuf[off+8:off+40])
			pieceSize := endOff - prevEnd
			if pieceSize <= 0 {
				return sealedDataError{fmt.Errorf("non-positive piece size %d at index %d", pieceSize, idx+i)}
			}
			from := curPos - prevEnd
			avail := pieceSize - from
			take := rem
			if avail < take {
				take = avail
			}
			if err := fn(streamPieceSlice{
				PieceID:   hex.EncodeToString(dig[:]),
				PieceSize: pieceSize,
				From:      from,
				To:        from + take,
			}); err != nil {
				return err
			}
			curPos += take
			rem -= take
			prevEnd = endOff
		}
		idx += availPieces
	}
	return nil
}

// LookupRange returns the ordered piece slices covering stream byte range
// [startOff, startOff+size). Production callers use ForEachInRange for O(1) RAM.
func (d *sealedPieceIndexDisk) LookupRange(startOff, size int64) ([]streamPieceSlice, error) {
	if size == 0 {
		if startOff < 0 {
			return nil, sealedDataError{fmt.Errorf("invalid sealed file range [%d, +%d)", startOff, size)}
		}
		return nil, nil
	}
	var out []streamPieceSlice
	err := d.ForEachInRange(startOff, size, func(sl streamPieceSlice) error {
		out = append(out, sl)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (d *sealedPieceIndexDisk) Close() error {
	if d == nil || d.f == nil {
		return nil
	}
	name := d.f.Name()
	err := d.f.Close()
	_ = os.Remove(name)
	d.f = nil
	return err
}

// marshalNoEscapeHTML encodes v as compact JSON without HTML-escaping <, >, &.
func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	raw := buf.Bytes()
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return raw, nil
}

// ---------------------------------------------------------------------------
// Streaming .didx reader (zero whole-index slice allocation)
// ---------------------------------------------------------------------------

// streamDynamicIndexDigests parses a .didx stream (headered EBSDIDX1 or
// headerless 40-byte entries) while computing its SHA-256 and byte length,
// calling onDigest for every 32-byte digest in order.
func streamDynamicIndexDigests(r io.Reader, onDigest func([32]byte) error) (int64, string, error) {
	h := sha256.New()
	tr := io.TeeReader(r, h)
	br := bufio.NewReaderSize(tr, 64<<10)

	var totalBytes int64
	peek8, err := br.Peek(8)
	if err != nil && err != io.EOF {
		return 0, "", fmt.Errorf("read didx header: %w", err)
	}
	if len(peek8) == 8 && [8]byte(peek8) == chunkfmt.DynamicIndexMagic {
		hdr := make([]byte, 4096)
		n, herr := io.ReadFull(br, hdr)
		totalBytes += int64(n)
		if herr != nil {
			return totalBytes, "", fmt.Errorf("read didx header: %w", herr)
		}
	}

	var entryBuf [40]byte
	for {
		n, rerr := io.ReadFull(br, entryBuf[:])
		totalBytes += int64(n)
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return totalBytes, "", fmt.Errorf("read didx entry: %w", rerr)
		}
		var dig [32]byte
		copy(dig[:], entryBuf[8:40])
		if onDigest != nil {
			if err := onDigest(dig); err != nil {
				return totalBytes, "", err
			}
		}
	}
	return totalBytes, hex.EncodeToString(h.Sum(nil)), nil
}
