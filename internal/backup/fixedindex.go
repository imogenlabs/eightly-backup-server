package backup

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log"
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

// fixedIndexDigestSize is the on-disk width of one .fidx entry (a raw SHA-256).
const fixedIndexDigestSize = 32

// maxFixedIndexChunks caps the number of chunk digests a single .fidx may claim.
// At 32 bytes per digest this is a ~256 MiB index — far beyond any legitimate
// backup (4 MiB chunks × 8M entries = 32 TiB of source data). The header's
// TotalSize/ChunkSize are attacker-controlled on the ingest path, so without
// this cap a crafted header drives an unbounded make() before any payload is
// read (EBS-108: unauthenticated OOM/crash).
const maxFixedIndexChunks = 8 * 1024 * 1024

// initialFixedIndexCap is how many digests ReadFixedIndex reserves before any
// arrive (128 KiB); the slice grows as the payload proves itself (EOS-2467).
const initialFixedIndexCap = 4096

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

	// numChunks is derived from attacker-controlled header fields. Compute it
	// without overflowing uint64 (TotalSize + ChunkSize - 1 can wrap) and cap
	// the count before allocating, so a crafted header can't drive an unbounded
	// make() into an OOM (EBS-108).
	numChunks := header.TotalSize / header.ChunkSize
	if header.TotalSize%header.ChunkSize != 0 {
		numChunks++ // ceil, without the wrap-prone (a+b-1)/b form
	}
	if numChunks > maxFixedIndexChunks {
		// A header claiming far more chunks than any real backup is an OOM-DoS
		// probe (EBS-108 / T1499). Reject AND log so the attempt is visible —
		// the parser has no request context, so the signal is the crafted count.
		log.Printf("[SECURITY] fidx.chunk_count_exceeded count=%d max=%d reason=%q",
			numChunks, maxFixedIndexChunks, "oversized .fidx header rejected before allocation")
		return header, nil, fmt.Errorf("fidx chunk count %d exceeds max %d", numChunks, maxFixedIndexChunks)
	}

	// Allocate against what the stream can actually deliver, never against the
	// header's claim alone: grow the slice as digests are read so a header that
	// promises N chunks but supplies fewer bytes fails on a short read instead
	// of reserving N*32 bytes up front. EOS-2467: the capacity used to be
	// numChunks itself, which reserved 256 MiB at the cap before reading one
	// digest; start small and let append grow with what actually arrives.
	digests := make([][32]byte, 0, min(numChunks, initialFixedIndexCap))
	for i := uint64(0); i < numChunks; i++ {
		var d [32]byte
		if _, err := io.ReadFull(r, d[:]); err != nil {
			return header, nil, fmt.Errorf("read fidx digest %d: %w", i, err)
		}
		digests = append(digests, d)
	}

	return header, digests, nil
}

// StreamFixedIndex streams an EBS .fidx binary index in O(1) RAM without
// capping the number of chunks. Because no slice is allocated up front, a
// crafted header claiming an enormous chunk count without matching payload
// fails immediately on the first short read without exhausting memory.
func StreamFixedIndex(r io.Reader, onDigest func([32]byte) error) (FixedIndexHeader, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 64<<10)
	}

	var buf [fixedIndexHeaderSize]byte
	if _, err := io.ReadFull(br, buf[:]); err != nil {
		return FixedIndexHeader{}, fmt.Errorf("read fidx header: %w", err)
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
		return header, fmt.Errorf("invalid fidx magic: %x", header.Magic)
	}
	if header.ChunkSize == 0 {
		return header, fmt.Errorf("fidx chunk size is zero")
	}

	numChunks := header.TotalSize / header.ChunkSize
	if header.TotalSize%header.ChunkSize != 0 {
		numChunks++
	}

	var d [32]byte
	for i := uint64(0); i < numChunks; i++ {
		if _, err := io.ReadFull(br, d[:]); err != nil {
			return header, fmt.Errorf("read fidx digest %d: %w", i, err)
		}
		if onDigest != nil {
			if err := onDigest(d); err != nil {
				return header, err
			}
		}
	}
	return header, nil
}
