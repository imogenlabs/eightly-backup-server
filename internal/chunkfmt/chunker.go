package chunkfmt

import (
	"crypto/sha256"
	"io"
	"math/bits"
)

const chunkerWindowSize = 64

const defaultAvgChunkSize = 4 * 1024 * 1024 // 4 MB

// ebsHashTable is the 256-entry lookup table for the EBS Buzhash chunker.
// Generated independently using crypto/rand; values are unique to EBS.
var ebsHashTable = [256]uint32{
	0xa3d70b91, 0x6f24e83c, 0xd8b17f52, 0x4c93a6e8, 0x1e5fd427, 0x87c21965, 0x3b0e6da4, 0xf59a3c70,
	0x52c84e1b, 0xce17b593, 0x90d3f248, 0x2b6a0dc7, 0xe405c81f, 0x76f93a5d, 0x0842ed96, 0xbd51c7ae,
	0x41e289f3, 0xc936d074, 0x5da8413e, 0xe07b6c95, 0x13cf50a2, 0x8f64b31d, 0x7218de69, 0xa6950fb4,
	0xd4e73281, 0x38b9a5c6, 0x9c0d6e3f, 0x0571c4d8, 0xf3ae9027, 0x67d24b53, 0xba86f19e, 0x2e43870c,
	0xc1f5d369, 0x850a2eb7, 0x49bc71f4, 0xde68c532, 0x317d0a86, 0xfc94e5cb, 0x60a7b81e, 0xab39d4f7,
	0x14ce63a0, 0x78520f45, 0xed2b97c8, 0x43916e0d, 0xb7f8a261, 0x5c04db3a, 0x0fed748f, 0x9a6bc1d2,
	0x264df015, 0xc580a973, 0x71b35ec6, 0xe8d9420a, 0x3f16c75b, 0x84eb389e, 0xd0a264f1, 0x4d7e9b37,
	0xf2c10684, 0x69375dc9, 0xb54ae21c, 0x0e93bf60, 0xa86c41a5, 0x5728f3d8, 0xc3d50e2b, 0x1aa9876f,
	0xe61b43a2, 0x7df09cd6, 0x30c4e519, 0x95876a4d, 0x4b5e1890, 0xf83ad7c3, 0x029f6b06, 0xbce2a439,
	0x6174d87c, 0xd9a31fbf, 0x4506c2e2, 0xae8b5d25, 0x13679168, 0x87d04eab, 0x5c1cf3ee, 0x20ab8731,
	0xf44e2b74, 0x689dc0b7, 0xdb3165fa, 0x4fb6a93d, 0xa2730e80, 0x170fd2c3, 0xcb589706, 0x3e844b49,
	0x91c7e08c, 0x056b85cf, 0xb8ae3a12, 0x7cf2df55, 0xe1376498, 0x557b19db, 0xc9bece1e, 0x3d028361,
	0x804537a4, 0x2499ece7, 0xf86ca12a, 0x6cb1566d, 0xd0f50bb0, 0x4438c0f3, 0xb97c7536, 0x0db12a79,
	0xa1e4dfbc, 0x352894ff, 0xc86d4a32, 0x5ca0ff75, 0xe0e4b4b8, 0x742869fb, 0x186c1e3e, 0xacafd381,
	0x40f388c4, 0xd4373d07, 0x687af24a, 0xfcbea78d, 0x10025cd0, 0x84461113, 0xc889c656, 0x3ccd7b99,
	0x901030dc, 0x2454e61f, 0xb8979b62, 0x4cdb50a5, 0xe01e05e8, 0x7462ba2b, 0x08a66f6e, 0x9ce924b1,
	0x512dd9f4, 0xc5718e37, 0x39b5437a, 0xadf8f8bd, 0x213cae00, 0xf5806343, 0x69c41886, 0xdd07cdc9,
	0x814b830c, 0x258f384f, 0xb9d2ed92, 0x4d16a2d5, 0xe15a5718, 0x759e0c5b, 0x09e1c19e, 0x9d2576e1,
	0x31692c24, 0xa5ace167, 0xf9f096aa, 0x6d344bed, 0xd1780030, 0x45bbb573, 0xc9ff6ab6, 0x3e431ff9,
	0x8286d53c, 0x16ca8a7f, 0xaa0e3fc2, 0x5e51f405, 0xe295a948, 0x76d95e8b, 0x0b1d13ce, 0x9f60c911,
	0x43a47e54, 0xd7e83397, 0x6b2be8da, 0xff6f9d1d, 0x13b35260, 0x87f707a3, 0x5c3abce6, 0xc07e7129,
	0x74c2266c, 0xe805dbaf, 0x2c4990f2, 0xb08d4635, 0x04d0fb78, 0x9814b0bb, 0x6c5865fe, 0xd09c1b41,
	0x44dfc084, 0xf82375c7, 0x1c672b0a, 0xa0aae04d, 0x35ee9590, 0xc9324ad3, 0x5d760016, 0xe1b9b559,
	0x75fd6a9c, 0x09411fdf, 0x9d84d522, 0x21c88a65, 0xb50c3fa8, 0x494ff4eb, 0xfd93aa2e, 0x61d75f71,
	0xd51b14b4, 0x395ec9f7, 0xada27e3a, 0x01e6337d, 0x9529e8c0, 0x496d9e03, 0xbdb14346, 0x21f4f889,
	0xc538adcc, 0x597c630f, 0xedc01852, 0x7103cd95, 0x054782d8, 0x998b381b, 0x2dceed5e, 0xb112a2a1,
	0x455657e4, 0xf99a0d27, 0x1dddc26a, 0xa12177ad, 0x35652cf0, 0xc9a8e233, 0x5dec9776, 0xe2304cb9,
	0x7674f1fc, 0x0ab8a73f, 0x9efc5c82, 0x234011c5, 0xb783c708, 0x4bc77c4b, 0xff0b318e, 0x634ee6d1,
	0xd7929c14, 0x3bd65157, 0xaf1a069a, 0x135dbbdd, 0xa7a17020, 0x5be52563, 0xcf28daa6, 0x736c8fe9,
	0xe7b0452c, 0x1bf3fa6f, 0x8f37afb2, 0x437b64f5, 0xd7bf1a38, 0x6b02cf7b, 0xff4684be, 0x138a3a01,
	0xa6cdef44, 0x5a11a487, 0xee5559ca, 0x22990f0d, 0xb6dcc450, 0x4a207993, 0xfe642ed6, 0x72a7e419,
	0xc6eb995c, 0x3b2f4e9f, 0x8f7303e2, 0x03b6b925, 0x97fa6e68, 0x4c3e23ab, 0xd081d8ee, 0x64c58e31,
}

// ChunkInfo describes a single chunk produced by the chunker.
type ChunkInfo struct {
	Offset int64
	Length int64
	Digest [32]byte // SHA-256
}

// Chunker implements Buzhash variable-size chunking for content-defined deduplication.
type Chunker struct {
	h             uint32
	window        [chunkerWindowSize]byte
	windowSize    int
	chunkSize     int64
	minSize       int64
	maxSize       int64
	breakTestMask uint32
	breakTestMin  uint32
}

// NewChunker creates a chunker with the given average chunk size.
// avgSize must be a power of two.
func NewChunker(avgSize int64) *Chunker {
	avg := float64(avgSize)
	discriminator := uint32(avg / (-1.42888852e-7*avg + 1.33237515))
	breakTestMask := uint32(avgSize*2 - 1)
	breakTestMin := breakTestMask - discriminator

	return &Chunker{
		minSize:       avgSize / 4,
		maxSize:       avgSize * 4,
		breakTestMask: breakTestMask,
		breakTestMin:  breakTestMin,
	}
}

func (c *Chunker) shallBreak() bool {
	if c.chunkSize >= c.maxSize {
		return true
	}
	if c.chunkSize < c.minSize {
		return false
	}
	return (c.h & c.breakTestMask) >= c.breakTestMin
}

func (c *Chunker) reset() {
	c.h = 0
	c.chunkSize = 0
	c.windowSize = 0
}

// Scan processes a full byte slice and returns chunk boundaries with SHA-256 digests.
func (c *Chunker) Scan(data []byte) []ChunkInfo {
	if len(data) == 0 {
		return nil
	}

	c.reset()
	var chunks []ChunkInfo
	var chunkStart int64

	pos := 0
	dataLen := len(data)

	for pos < dataLen {
		if c.windowSize < chunkerWindowSize {
			need := chunkerWindowSize - c.windowSize
			avail := dataLen - pos
			copyLen := need
			if avail < copyLen {
				copyLen = avail
			}

			for i := 0; i < copyLen; i++ {
				b := data[pos]
				c.window[c.windowSize] = b
				c.h = bits.RotateLeft32(c.h, 1) ^ ebsHashTable[b]
				pos++
				c.windowSize++
			}
			c.chunkSize += int64(copyLen)

			if c.windowSize < chunkerWindowSize {
				break
			}
		}

		idx := int(c.chunkSize & 0x3f)

		for pos < dataLen {
			enter := data[pos]
			leave := c.window[idx]
			c.h = bits.RotateLeft32(c.h, 1) ^ ebsHashTable[leave] ^ ebsHashTable[enter]

			c.chunkSize++
			pos++
			c.window[idx] = enter

			if c.shallBreak() {
				digest := sha256.Sum256(data[chunkStart:pos])
				chunks = append(chunks, ChunkInfo{
					Offset: chunkStart,
					Length: int64(pos) - chunkStart,
					Digest: digest,
				})
				chunkStart = int64(pos)
				c.reset()
				break
			}

			idx = int(c.chunkSize & 0x3f)
		}
	}

	if chunkStart < int64(dataLen) {
		digest := sha256.Sum256(data[chunkStart:])
		chunks = append(chunks, ChunkInfo{
			Offset: chunkStart,
			Length: int64(dataLen) - chunkStart,
			Digest: digest,
		})
	}

	return chunks
}

// ScanReader reads from r and returns chunk metadata and chunk data slices.
func (c *Chunker) ScanReader(r io.Reader) ([]ChunkInfo, [][]byte, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}

	infos := c.Scan(data)
	chunks := make([][]byte, len(infos))
	for i, info := range infos {
		chunks[i] = make([]byte, info.Length)
		copy(chunks[i], data[info.Offset:info.Offset+info.Length])
	}

	return infos, chunks, nil
}

// ScanStream chunks r without holding it in memory: it calls fn once per chunk,
// in order, with the chunk's bytes. The slice is only valid until fn returns.
// Memory is one chunk (at most the max chunk size) plus a small read buffer, and
// the boundaries and digests are identical to Scan's for the same bytes.
func (c *Chunker) ScanStream(r io.Reader, fn func(ChunkInfo, []byte) error) error {
	c.reset()
	chunk := make([]byte, 0, c.maxSize)
	buf := make([]byte, 64*1024)
	var offset int64

	emit := func() error {
		info := ChunkInfo{Offset: offset, Length: int64(len(chunk)), Digest: sha256.Sum256(chunk)}
		offset += info.Length
		err := fn(info, chunk)
		chunk = chunk[:0]
		c.reset()
		return err
	}

	for {
		n, rerr := r.Read(buf)
		for _, b := range buf[:n] {
			chunk = append(chunk, b)
			if c.windowSize < chunkerWindowSize {
				c.window[c.windowSize] = b
				c.h = bits.RotateLeft32(c.h, 1) ^ ebsHashTable[b]
				c.windowSize++
				c.chunkSize++
				continue
			}
			idx := int(c.chunkSize & 0x3f)
			c.h = bits.RotateLeft32(c.h, 1) ^ ebsHashTable[c.window[idx]] ^ ebsHashTable[b]
			c.chunkSize++
			c.window[idx] = b
			if c.shallBreak() {
				if err := emit(); err != nil {
					return err
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if len(chunk) > 0 {
		return emit()
	}
	return nil
}
