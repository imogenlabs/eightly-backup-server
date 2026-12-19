package backup

import (
	"bytes"
	"io"
	"runtime"
	"testing"
)

// syntheticFixedIndexReader emits a valid .fidx header followed by n synthetic
// 32-byte digests in O(1) memory so StreamFixedIndex can be proven past
// maxFixedIndexChunks without writing hundreds of MiB to disk.
type syntheticFixedIndexReader struct {
	hdr       []byte
	hdrOff    int
	remaining uint64
	curIdx    uint64
}

func newSyntheticFixedIndexReader(n uint64) *syntheticFixedIndexReader {
	return &syntheticFixedIndexReader{
		hdr:       craftHeader(4096, n*4096, nil),
		remaining: n * fixedIndexDigestSize,
	}
}

func (r *syntheticFixedIndexReader) Read(p []byte) (int, error) {
	if r.hdrOff < len(r.hdr) {
		n := copy(p, r.hdr[r.hdrOff:])
		r.hdrOff += n
		return n, nil
	}
	if r.remaining == 0 {
		return 0, io.EOF
	}
	want := len(p)
	if uint64(want) > r.remaining {
		want = int(r.remaining)
	}
	for i := 0; i < want; i++ {
		p[i] = byte(r.curIdx + uint64(i))
	}
	r.curIdx += uint64(want)
	r.remaining -= uint64(want)
	return want, nil
}

// TestStreamFixedIndex_ExceedsLegacyCapAndRejectsLyingHeader proves that
// StreamFixedIndex removes the artificial maxFixedIndexChunks ceiling in O(1)
// RAM while still refusing a lying header without allocating.
func TestStreamFixedIndex_ExceedsLegacyCapAndRejectsLyingHeader(t *testing.T) {
	// 1. Lying header claiming ~1 EiB with zero payload fails immediately in O(1) RAM.
	lying := craftHeader(1, 1<<60, nil)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, err := StreamFixedIndex(bytes.NewReader(lying), nil); err == nil {
		t.Fatal("lying fidx header with no payload was accepted")
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Fatalf("lying header allocated %d bytes, want < 1 MiB", got)
	}

	// 2. Real stream exceeding maxFixedIndexChunks (8,388,608 + 128 entries =
	// >256 MiB index) streams cleanly with fixed memory.
	const n = maxFixedIndexChunks + 128
	var count uint64
	if _, err := StreamFixedIndex(newSyntheticFixedIndexReader(n), func([32]byte) error {
		count++
		return nil
	}); err != nil {
		t.Fatalf("StreamFixedIndex(%d): %v", n, err)
	}
	if count != n {
		t.Fatalf("streamed %d digests, want %d", count, n)
	}
}
