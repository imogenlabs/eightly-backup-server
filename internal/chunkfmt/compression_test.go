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
