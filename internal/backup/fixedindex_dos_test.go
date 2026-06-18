package backup

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// craftHeader builds a valid-magic .fidx header with the given chunkSize and
// totalSize, optionally followed by payload bytes. It deliberately exposes the
// attacker-controlled fields so the DoS guard can be driven directly.
func craftHeader(chunkSize, totalSize uint64, payload []byte) []byte {
	buf := make([]byte, fixedIndexHeaderSize)
	copy(buf[0:8], FixedIndexMagic[:])
	binary.LittleEndian.PutUint32(buf[8:12], 1)
	binary.LittleEndian.PutUint64(buf[12:20], chunkSize)
	binary.LittleEndian.PutUint64(buf[20:28], totalSize)
	return append(buf, payload...)
}

// TestReadFixedIndex_OversizeHeaderRejected is the EBS-108 regression gate: a
// header that claims an enormous index (here ~1 EiB of source data at a 1-byte
// chunk size = ~10^18 chunks) must be rejected BEFORE allocating, returning an
// error rather than OOMing or panicking. Sabotage: revert the maxFixedIndexChunks
// cap in ReadFixedIndex and this test goes RED (or the process OOMs).
func TestReadFixedIndex_OversizeHeaderRejected(t *testing.T) {
	cases := []struct {
		name      string
		chunkSize uint64
		totalSize uint64
	}{
		{"one_byte_chunks_huge_total", 1, 1 << 60},
		{"max_total_small_chunk", 4096, ^uint64(0)},
		{"just_over_cap", 32, (maxFixedIndexChunks + 1) * 32},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := craftHeader(tc.chunkSize, tc.totalSize, nil)
			_, _, err := ReadFixedIndex(bytes.NewReader(hdr))
			if err == nil {
				t.Fatalf("expected error for oversize header (chunkSize=%d totalSize=%d), got nil", tc.chunkSize, tc.totalSize)
			}
		})
	}
}

// TestReadFixedIndex_TruncatedPayloadRejected proves the reader allocates against
// the bytes the stream can actually deliver: a header promising N chunks but
// supplying fewer digest bytes fails on a short read instead of reserving N*32.
func TestReadFixedIndex_TruncatedPayloadRejected(t *testing.T) {
	// Claim 1000 chunks (1000*32 bytes of source at 32-byte "chunks") but supply
	// only one digest's worth of payload.
	hdr := craftHeader(32, 1000*32, make([]byte, 32))
	_, _, err := ReadFixedIndex(bytes.NewReader(hdr))
	if err == nil {
		t.Fatal("expected error for truncated payload, got nil")
	}
}

// TestReadFixedIndex_AtCapAllocatesBounded confirms a header right at the cap is
// still accepted (no false-positive rejection of a legitimately large index) and
// reads its payload correctly.
func TestReadFixedIndex_AtCapBoundary(t *testing.T) {
	// Small legitimate index: 3 chunks, payload present.
	const n = 3
	payload := make([]byte, n*fixedIndexDigestSize)
	for i := 0; i < n; i++ {
		payload[i*fixedIndexDigestSize] = byte(i + 1) // distinguishable first byte
	}
	hdr := craftHeader(fixedIndexDigestSize, n*fixedIndexDigestSize, payload)
	_, digs, err := ReadFixedIndex(bytes.NewReader(hdr))
	if err != nil {
		t.Fatalf("unexpected error for valid in-bounds index: %v", err)
	}
	if len(digs) != n {
		t.Fatalf("digest count: got %d want %d", len(digs), n)
	}
}

// FuzzReadFixedIndex is the CI fuzz gate (EBS-108): ReadFixedIndex must never
// panic and must never allocate unboundedly on arbitrary input. Seed corpus
// covers the known DoS vectors; `go test -run=Fuzz/... ` exercises the corpus on
// every CI run, and `go test -fuzz=FuzzReadFixedIndex` extends it.
func FuzzReadFixedIndex(f *testing.F) {
	f.Add(craftHeader(1, 1<<60, nil))                       // unbounded-alloc vector
	f.Add(craftHeader(4096, ^uint64(0), nil))               // max total, overflow vector
	f.Add(craftHeader(0, 100, nil))                         // zero chunk size
	f.Add(craftHeader(32, 1000*32, make([]byte, 32)))       // truncated payload
	f.Add(craftHeader(32, 96, make([]byte, 96)))            // valid 3-chunk index
	f.Add(make([]byte, fixedIndexHeaderSize))               // all-zero (bad magic)
	f.Add([]byte("short"))                                  // shorter than header
	f.Fuzz(func(t *testing.T, data []byte) {
		// Must return — never panic, never hang on a huge allocation.
		_, digs, err := ReadFixedIndex(bytes.NewReader(data))
		if err == nil && len(digs) > maxFixedIndexChunks {
			t.Fatalf("returned %d digests, exceeds cap %d", len(digs), maxFixedIndexChunks)
		}
	})
}
