package chunkfmt

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
)

// DynamicIndexMagic identifies an EBS .didx file.
// Unique to Eight.ly Backup Server — not compatible with other backup formats.
var DynamicIndexMagic = [8]byte{'E', 'B', 'S', 'D', 'I', 'D', 'X', '1'}

// DynamicIndexHeader is the header for .didx files.
// Layout: magic(8) + version(4) + indexCsum(32) + uuid(16) + ctime(8) + reserved
type DynamicIndexHeader struct {
	Magic     [8]byte
	Version   uint32
	IndexCsum [32]byte
	UUID      [16]byte
	Ctime     int64
}

// DynamicEntry represents one chunk in a dynamic index.
type DynamicEntry struct {
	EndOffset uint64
	Digest    [32]byte
}

const dynamicIndexHeaderSize = 4096
const dynamicEntrySize = 40 // 8 bytes offset + 32 bytes digest

// WriteDynamicIndex writes an EBS .didx binary index.
func WriteDynamicIndex(w io.Writer, entries []DynamicEntry) error {
	h := sha256.New()
	entryBuf := make([]byte, dynamicEntrySize)
	for _, e := range entries {
		binary.LittleEndian.PutUint64(entryBuf[0:8], e.EndOffset)
		copy(entryBuf[8:40], e.Digest[:])
		h.Write(entryBuf)
	}
	var indexCsum [32]byte
	copy(indexCsum[:], h.Sum(nil))

	header := make([]byte, dynamicIndexHeaderSize)
	copy(header[0:8], DynamicIndexMagic[:])
	binary.LittleEndian.PutUint32(header[8:12], 1) // version
	copy(header[12:44], indexCsum[:])
	// uuid at 44:60 left zeroed
	// ctime at 60:68 left zeroed

	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("write didx header: %w", err)
	}

	for _, e := range entries {
		binary.LittleEndian.PutUint64(entryBuf[0:8], e.EndOffset)
		copy(entryBuf[8:40], e.Digest[:])
		if _, err := w.Write(entryBuf); err != nil {
			return fmt.Errorf("write didx entry: %w", err)
		}
	}

	return nil
}

// ReadDynamicIndex reads an EBS .didx binary index.
func ReadDynamicIndex(r io.Reader) (DynamicIndexHeader, []DynamicEntry, error) {
	buf := make([]byte, dynamicIndexHeaderSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return DynamicIndexHeader{}, nil, fmt.Errorf("read didx header: %w", err)
	}

	var header DynamicIndexHeader
	copy(header.Magic[:], buf[0:8])
	header.Version = binary.LittleEndian.Uint32(buf[8:12])
	copy(header.IndexCsum[:], buf[12:44])
	copy(header.UUID[:], buf[44:60])
	header.Ctime = int64(binary.LittleEndian.Uint64(buf[60:68]))

	if header.Magic != DynamicIndexMagic {
		return header, nil, fmt.Errorf("invalid didx magic: %x", header.Magic)
	}

	var entries []DynamicEntry
	entryBuf := make([]byte, dynamicEntrySize)
	for {
		_, err := io.ReadFull(r, entryBuf)
		if err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return header, nil, fmt.Errorf("read didx entry: %w", err)
		}
		var e DynamicEntry
		e.EndOffset = binary.LittleEndian.Uint64(entryBuf[0:8])
		copy(e.Digest[:], entryBuf[8:40])
		entries = append(entries, e)
	}

	return header, entries, nil
}

// ParseDynamicIndex reads a whole .didx in either layout that exists on disk:
// the headered form this package writes (EBSDIDX1 magic, then entries), or the
// bare 40-byte entries an Eight.ly OS box uploads (eightly-os internal/ebsclient
// buildDynamicIndex, EOS-2453). A headerless file must be an exact multiple of
// the entry size; anything else is an error, so GC still fails closed on a
// truncated index.
func ParseDynamicIndex(data []byte) ([]DynamicEntry, error) {
	if len(data) >= len(DynamicIndexMagic) && [8]byte(data[:8]) == DynamicIndexMagic {
		_, entries, err := ReadDynamicIndex(bytes.NewReader(data))
		return entries, err
	}
	if len(data)%dynamicEntrySize != 0 {
		return nil, fmt.Errorf("didx is neither headered nor whole entries: %d bytes is not a multiple of %d", len(data), dynamicEntrySize)
	}
	entries := make([]DynamicEntry, 0, len(data)/dynamicEntrySize)
	for off := 0; off < len(data); off += dynamicEntrySize {
		var e DynamicEntry
		e.EndOffset = binary.LittleEndian.Uint64(data[off : off+8])
		copy(e.Digest[:], data[off+8:off+dynamicEntrySize])
		entries = append(entries, e)
	}
	return entries, nil
}

// StreamDynamicIndex streams a .didx in either layout on disk (headered with
// DynamicIndexMagic or bare 40-byte entries from Eight.ly OS, EOS-2453),
// calling onEntry once per entry in O(1) RAM. A truncated header or trailing
// partial entry returns an error so callers fail closed.
func StreamDynamicIndex(r io.Reader, onEntry func(DynamicEntry) error) error {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 64<<10)
	}

	var head [8]byte
	n, err := io.ReadFull(br, head[:])
	if err != nil {
		if err == io.EOF && n == 0 {
			return nil
		}
		if err == io.ErrUnexpectedEOF {
			return fmt.Errorf("didx is neither headered nor whole entries: %d bytes is not a multiple of %d", n, dynamicEntrySize)
		}
		return fmt.Errorf("read didx prefix: %w", err)
	}

	var entryBuf [dynamicEntrySize]byte
	if head == DynamicIndexMagic {
		if _, err := io.CopyN(io.Discard, br, dynamicIndexHeaderSize-int64(len(head))); err != nil {
			return fmt.Errorf("read didx header: %w", err)
		}
	} else {
		copy(entryBuf[:8], head[:])
		if _, err := io.ReadFull(br, entryBuf[8:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return fmt.Errorf("didx is neither headered nor whole entries: truncated entry")
			}
			return fmt.Errorf("read didx entry: %w", err)
		}
		if onEntry != nil {
			var e DynamicEntry
			e.EndOffset = binary.LittleEndian.Uint64(entryBuf[0:8])
			copy(e.Digest[:], entryBuf[8:40])
			if err := onEntry(e); err != nil {
				return err
			}
		}
	}

	for {
		n, err := io.ReadFull(br, entryBuf[:])
		if err != nil {
			if err == io.EOF && n == 0 {
				return nil
			}
			if err == io.ErrUnexpectedEOF {
				return fmt.Errorf("didx truncated mid-entry (%d trailing bytes)", n)
			}
			return fmt.Errorf("read didx entry: %w", err)
		}
		if onEntry != nil {
			var e DynamicEntry
			e.EndOffset = binary.LittleEndian.Uint64(entryBuf[0:8])
			copy(e.Digest[:], entryBuf[8:40])
			if err := onEntry(e); err != nil {
				return err
			}
		}
	}
}

// DynamicIndexFileWriter writes a headered .didx directly to an *os.File in
// O(1) RAM regardless of how many entries it holds.
type DynamicIndexFileWriter struct {
	f     *os.File
	bw    *bufio.Writer
	h     hash.Hash
	buf   [dynamicEntrySize]byte
	count int64
}

// NewDynamicIndexFileWriter prepares f (which must be writable and seekable)
// for streaming .didx entries.
func NewDynamicIndexFileWriter(f *os.File) (*DynamicIndexFileWriter, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek didx file: %w", err)
	}
	if err := f.Truncate(0); err != nil {
		return nil, fmt.Errorf("truncate didx file: %w", err)
	}
	bw := bufio.NewWriterSize(f, 64<<10)
	var zeros [dynamicIndexHeaderSize]byte
	if _, err := bw.Write(zeros[:]); err != nil {
		return nil, fmt.Errorf("write didx placeholder header: %w", err)
	}
	return &DynamicIndexFileWriter{
		f:  f,
		bw: bw,
		h:  sha256.New(),
	}, nil
}

// WriteEntry appends one entry to the .didx stream and folds it into the
// header checksum.
func (w *DynamicIndexFileWriter) WriteEntry(e DynamicEntry) error {
	binary.LittleEndian.PutUint64(w.buf[0:8], e.EndOffset)
	copy(w.buf[8:40], e.Digest[:])
	w.h.Write(w.buf[:])
	if _, err := w.bw.Write(w.buf[:]); err != nil {
		return fmt.Errorf("write didx entry: %w", err)
	}
	w.count++
	return nil
}

// Finish flushes all entries, writes the finalized 4096-byte header at offset
// 0, rewinds f to offset 0 for reading, and returns the total file size.
func (w *DynamicIndexFileWriter) Finish() (int64, error) {
	if w == nil || w.f == nil {
		return 0, errors.New("didx writer is closed")
	}
	if err := w.bw.Flush(); err != nil {
		return 0, fmt.Errorf("flush didx entries: %w", err)
	}
	var header [dynamicIndexHeaderSize]byte
	copy(header[0:8], DynamicIndexMagic[:])
	binary.LittleEndian.PutUint32(header[8:12], 1)
	copy(header[12:44], w.h.Sum(nil))
	if _, err := w.f.WriteAt(header[:], 0); err != nil {
		return 0, fmt.Errorf("write didx header: %w", err)
	}
	if _, err := w.f.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("rewind didx file: %w", err)
	}
	return dynamicIndexHeaderSize + w.count*dynamicEntrySize, nil
}
