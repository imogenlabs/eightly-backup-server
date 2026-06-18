package chunkfmt

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestCompressDecompressRoundTrip(t *testing.T) {
	original := make([]byte, 1024*1024)
	rand.Read(original)

	compressed, err := CompressChunk(original)
	if err != nil {
		t.Fatalf("CompressChunk: %v", err)
	}

	decompressed, err := DecompressChunk(compressed)
	if err != nil {
		t.Fatalf("DecompressChunk: %v", err)
	}

	if !bytes.Equal(original, decompressed) {
		t.Fatal("round-trip data mismatch")
	}
}

func TestCompressReducesSize(t *testing.T) {
	// Highly compressible data (repeated pattern)
	original := bytes.Repeat([]byte("hello world backup data "), 100000)

	compressed, err := CompressChunk(original)
	if err != nil {
		t.Fatal(err)
	}

	if len(compressed) >= len(original) {
		t.Errorf("compression didn't reduce size: %d -> %d", len(original), len(compressed))
	}
}

func TestCompressEmpty(t *testing.T) {
	compressed, err := CompressChunk([]byte{})
	if err != nil {
		t.Fatal(err)
	}

	decompressed, err := DecompressChunk(compressed)
	if err != nil {
		t.Fatal(err)
	}

	if len(decompressed) != 0 {
		t.Errorf("expected empty, got %d bytes", len(decompressed))
	}
}

func TestDecompressInvalid(t *testing.T) {
	_, err := DecompressChunk([]byte("not valid zstd data"))
	if err == nil {
		t.Fatal("expected error for invalid data")
	}
}

// TestDecompressBombRejected proves SA-012: a tiny, highly-compressible chunk
// that would inflate well past MaxDecompressedChunkSize is rejected instead of
// being decompressed into memory.
func TestDecompressBombRejected(t *testing.T) {
	// All-zero input compresses to a few bytes but inflates 1:1 on decode.
	bomb := make([]byte, MaxDecompressedChunkSize+1024*1024)
	compressed, err := CompressChunk(bomb)
	if err != nil {
		t.Fatalf("CompressChunk: %v", err)
	}
	if len(compressed) >= MaxDecompressedChunkSize {
		t.Fatalf("test setup: compressed payload %d not small (should be a bomb)", len(compressed))
	}

	out, err := DecompressChunk(compressed)
	if err == nil {
		t.Fatalf("expected oversized decompression to be rejected, got %d bytes", len(out))
	}
}

// TestDecompressAtCapRoundTrips proves the cap does not break legitimate large
// chunks: a chunk exactly at the cap must still decode correctly.
func TestDecompressAtCapRoundTrips(t *testing.T) {
	original := bytes.Repeat([]byte("eightly backup chunk payload "), MaxDecompressedChunkSize/29)
	if len(original) > MaxDecompressedChunkSize {
		original = original[:MaxDecompressedChunkSize]
	}

	compressed, err := CompressChunk(original)
	if err != nil {
		t.Fatalf("CompressChunk: %v", err)
	}
	decompressed, err := DecompressChunk(compressed)
	if err != nil {
		t.Fatalf("DecompressChunk at cap should succeed: %v", err)
	}
	if !bytes.Equal(original, decompressed) {
		t.Fatal("round-trip mismatch for chunk at cap")
	}
}
