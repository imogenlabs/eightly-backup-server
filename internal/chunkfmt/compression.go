package chunkfmt

import (
	"fmt"

	"github.com/klauspost/compress/zstd"
)

// MaxDecompressedChunkSize bounds how many bytes DecompressChunk will emit for a
// single chunk (SA-012, zstd decompression bomb). A legitimate backup chunk is
// content-defined and capped by the chunker at avgSize*4; the largest avg in use
// is the 4 MiB default (-> 16 MiB max), and the EOS agent runs at
// 1 MiB avg (-> 4 MiB max). 64 MiB gives a wide safety margin over any real
// chunk while still refusing a hostile blob that would otherwise inflate to
// gigabytes and exhaust memory on the restore/verify path (decompress runs after
// decrypt in chunkstore.openFromDisk).
const MaxDecompressedChunkSize = 64 * 1024 * 1024

var (
	zstdEncoder *zstd.Encoder
	zstdDecoder *zstd.Decoder
)

func init() {
	var err error
	zstdEncoder, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		panic(fmt.Sprintf("failed to create zstd encoder: %v", err))
	}
	// WithDecoderMaxMemory caps the decoded output the decoder will produce. The
	// decoder rejects a frame both up front (when its header declares a content
	// size over the cap, before allocating) and during decode (running total over
	// the cap), returning ErrDecoderSizeExceeded either way. The library default
	// is 64 GiB, which is no protection at all for single backup chunks.
	zstdDecoder, err = zstd.NewReader(nil, zstd.WithDecoderMaxMemory(MaxDecompressedChunkSize))
	if err != nil {
		panic(fmt.Sprintf("failed to create zstd decoder: %v", err))
	}
}

// CompressChunk compresses data using zstd at level 1 (SpeedFastest).
func CompressChunk(data []byte) ([]byte, error) {
	return zstdEncoder.EncodeAll(data, nil), nil
}

// DecompressChunk decompresses zstd-compressed data, refusing output larger than
// MaxDecompressedChunkSize so a crafted, highly-compressible chunk cannot inflate
// to an unbounded size and exhaust memory (SA-012). The cap is enforced by the
// shared decoder (WithDecoderMaxMemory); the post-decode length check is a belt-
// and-suspenders guard in case a future decoder option changes that behaviour.
func DecompressChunk(data []byte) ([]byte, error) {
	result, err := zstdDecoder.DecodeAll(data, nil)
	if err != nil {
		return nil, fmt.Errorf("zstd decompress: %w", err)
	}
	if len(result) > MaxDecompressedChunkSize {
		return nil, fmt.Errorf("zstd decompress: output %d exceeds cap %d", len(result), MaxDecompressedChunkSize)
	}
	return result, nil
}
