package backup

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// FixedIndexMagic identifies an EBS .fidx file.
// Unique to Eight.ly Backup Server — not compatible with other backup formats.
var FixedIndexMagic = [8]byte{'E', 'B', 'S', 'F', 'I', 'D', 'X', '1'}

// FixedIndexHeader is the header for .fidx files.
// Layout: magic(8) + version(4) + chunkSize(8) + totalSize(8) + indexCsum(32) + uuid(16) + ctime(8) + reserved
type FixedIndexHeader struct {
	Magic     [8]byte
	Version   uint32
	ChunkSize uint64
	TotalSize uint64
	IndexCsum [32]byte
	UUID      [16]byte
	Ctime     int64
}

const fixedIndexHeaderSize = 4096

// WriteFixedIndex writes an EBS .fidx binary index.
func WriteFixedIndex(w io.Writer, size uint64, chunkSize uint64, digests [][32]byte) error {
	h := sha256.New()
	for _, d := range digests {
		h.Write(d[:])
	}
	var indexCsum [32]byte
	copy(indexCsum[:], h.Sum(nil))

	buf := make([]byte, fixedIndexHeaderSize)
	copy(buf[0:8], FixedIndexMagic[:])
	binary.LittleEndian.PutUint32(buf[8:12], 1) // version
	binary.LittleEndian.PutUint64(buf[12:20], chunkSize)
	binary.LittleEndian.PutUint64(buf[20:28], size)
	copy(buf[28:60], indexCsum[:])
	// uuid at 60:76 left zeroed
	// ctime at 76:84 left zeroed

	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("write fidx header: %w", err)
	}

	for _, d := range digests {
		if _, err := w.Write(d[:]); err != nil {
			return fmt.Errorf("write fidx digest: %w", err)
		}
	}

	return nil
}

// ReadFixedIndex reads an EBS .fidx binary index.
func ReadFixedIndex(r io.Reader) (FixedIndexHeader, [][32]byte, error) {
	buf := make([]byte, fixedIndexHeaderSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return FixedIndexHeader{}, nil, fmt.Errorf("read fidx header: %w", err)
	}

	var header FixedIndexHeader
	copy(header.Magic[:], buf[0:8])
	header.Version = binary.LittleEndian.Uint32(buf[8:12])
	header.ChunkSize = binary.LittleEndian.Uint64(buf[12:20])
	header.TotalSize = binary.LittleEndian.Uint64(buf[20:28])
	copy(header.IndexCsum[:], buf[28:60])
	copy(header.UUID[:], buf[60:76])
	header.Ctime = int64(binary.LittleEndian.Uint64(buf[76:84]))

	if header.Magic != FixedIndexMagic {
		return header, nil, fmt.Errorf("invalid fidx magic: %x", header.Magic)
	}

	if header.ChunkSize == 0 {
		return header, nil, fmt.Errorf("fidx chunk size is zero")
	}

	numChunks := (header.TotalSize + header.ChunkSize - 1) / header.ChunkSize
	digests := make([][32]byte, numChunks)

	for i := range digests {
		if _, err := io.ReadFull(r, digests[i][:]); err != nil {
			return header, nil, fmt.Errorf("read fidx digest %d: %w", i, err)
		}
	}

	return header, digests, nil
}
