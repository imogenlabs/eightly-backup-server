package chunkfmt

import (
	"bytes"
	"io"
	"math/rand"
	"runtime"
	"testing"
	"testing/iotest"
)

// prngReader yields n deterministic pseudo-random bytes without holding them.
type prngReader struct {
	left int64
	x    uint64
}

func (p *prngReader) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(b)) > p.left {
		b = b[:p.left]
	}
	for i := range b {
		p.x ^= p.x << 13
		p.x ^= p.x >> 7
		p.x ^= p.x << 17
		b[i] = byte(p.x)
	}
	p.left -= int64(len(b))
	return len(b), nil
}

func streamAll(t *testing.T, c *Chunker, r io.Reader) []ChunkInfo {
	t.Helper()
	var got []ChunkInfo
	var joined bytes.Buffer
	err := c.ScanStream(r, func(info ChunkInfo, data []byte) error {
		if int64(len(data)) != info.Length {
			t.Fatalf("chunk at %d: %d bytes for length %d", info.Offset, len(data), info.Length)
		}
		got = append(got, info)
		joined.Write(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if int64(joined.Len()) != sumLengths(got) {
		t.Fatal("chunks do not add up")
	}
	return got
}

func sumLengths(infos []ChunkInfo) (n int64) {
	for _, i := range infos {
		n += i.Length
	}
	return n
}

// The streaming path must cut exactly where Scan does, whatever size the reads
// arrive in, or dedup against existing backups would stop matching.
func TestScanStreamMatchesScan(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	sizes := []int{0, 1, 63, 64, 65, 1000, 1 << 18, 5<<20 + 123, 17 << 20}
	for _, size := range sizes {
		data := make([]byte, size)
		rng.Read(data)
		want := NewChunker(1 << 20).Scan(data)
		readers := map[string]io.Reader{
			"plain":    bytes.NewReader(data),
			"one byte": iotest.OneByteReader(bytes.NewReader(data)),
			"half":     iotest.HalfReader(bytes.NewReader(data)),
			"data+eof": iotest.DataErrReader(bytes.NewReader(data)),
		}
		if size > 1<<20 {
			delete(readers, "one byte") // same code path, just slow
		}
		for name, r := range readers {
			got := streamAll(t, NewChunker(1<<20), r)
			if len(got) != len(want) {
				t.Fatalf("size %d (%s): %d chunks, Scan made %d", size, name, len(got), len(want))
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("size %d (%s): chunk %d is %+v, Scan has %+v", size, name, i, got[i], want[i])
				}
			}
		}
	}
}

func TestScanStreamConstantDataHitsMax(t *testing.T) {
	data := make([]byte, 9<<20)
	want := NewChunker(1 << 20).Scan(data)
	got := streamAll(t, NewChunker(1<<20), bytes.NewReader(data))
	if len(got) != len(want) {
		t.Fatalf("%d chunks, Scan made %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chunk %d differs", i)
		}
	}
}

// 384 MiB goes through while the heap stays within a few chunks. ScanReader on
// the same input holds the whole stream twice.
func TestScanStreamMemoryIsBounded(t *testing.T) {
	const total = 384 << 20
	const bound = 64 << 20

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak uint64
	var seen int64
	err := NewChunker(1<<20).ScanStream(&prngReader{left: total, x: 88172645463325252}, func(info ChunkInfo, _ []byte) error {
		seen += info.Length
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		if m.HeapAlloc > peak {
			peak = m.HeapAlloc
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != total {
		t.Fatalf("chunked %d bytes, want %d", seen, int64(total))
	}
	if used := int64(peak) - int64(base.HeapAlloc); used > bound {
		t.Fatalf("heap grew by %d MiB while streaming %d MiB (bound %d MiB)", used>>20, total>>20, bound>>20)
	}
}
