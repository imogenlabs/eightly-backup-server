package chunkfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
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
