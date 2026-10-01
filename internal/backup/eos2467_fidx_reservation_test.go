package backup

import (
	"bytes"
	"runtime"
	"testing"
)

// EOS-2467: a header claiming the maximum chunk count, with no digests behind
// it, must fail on the short read having cost only what it carried. The reader
// used to reserve numChunks*32 bytes (256 MiB at the cap) before reading one
// digest, which froze the 30-second fuzz pass under GOMEMLIMIT.
func TestEOS2467_AnEmptyMaxCountIndexReservesNothing(t *testing.T) {
	data := craftHeader(1, maxFixedIndexChunks, nil)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _, err := ReadFixedIndex(bytes.NewReader(data))
	runtime.ReadMemStats(&after)

	if err == nil {
		t.Fatal("a header with no digests behind it was accepted")
	}
	const limit = 1 << 20
	if got := after.TotalAlloc - before.TotalAlloc; got > limit {
		t.Fatalf("reading an %d-byte index allocated %d bytes; want under %d", len(data), got, limit)
	}
}

// The fix must not cost real indexes their digests.
func TestEOS2467_ARealIndexStillReadsEveryDigest(t *testing.T) {
	const n = 10000
	payload := make([]byte, n*32)
	for i := range payload {
		payload[i] = byte(i)
	}
	_, digs, err := ReadFixedIndex(bytes.NewReader(craftHeader(32, n*32, payload)))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(digs) != n {
		t.Fatalf("got %d digests, want %d", len(digs), n)
	}
	if !bytes.Equal(digs[n-1][:], payload[(n-1)*32:]) {
		t.Fatal("last digest does not match the payload")
	}
}
