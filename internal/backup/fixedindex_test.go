package backup

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestFixedIndexRoundTrip(t *testing.T) {
	digests := make([][32]byte, 10)
	for i := range digests {
		digests[i] = sha256.Sum256([]byte{byte(i)})
	}

	chunkSize := uint64(4 * 1024 * 1024)
	size := uint64(len(digests)) * chunkSize

	var buf bytes.Buffer
	if err := WriteFixedIndex(&buf, size, chunkSize, digests); err != nil {
		t.Fatalf("WriteFixedIndex: %v", err)
	}

	header, readDigests, err := ReadFixedIndex(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadFixedIndex: %v", err)
	}

	if header.Magic != FixedIndexMagic {
		t.Errorf("magic mismatch: got %x", header.Magic)
	}
	if header.TotalSize != size {
		t.Errorf("size mismatch: got %d want %d", header.TotalSize, size)
	}
	if header.ChunkSize != chunkSize {
		t.Errorf("chunk size mismatch: got %d want %d", header.ChunkSize, chunkSize)
	}
	if len(readDigests) != len(digests) {
		t.Fatalf("digest count: got %d want %d", len(readDigests), len(digests))
	}
	for i := range digests {
		if readDigests[i] != digests[i] {
			t.Errorf("digest %d mismatch", i)
		}
	}
}

func TestFixedIndexChecksum(t *testing.T) {
	digests := make([][32]byte, 5)
	for i := range digests {
		digests[i] = sha256.Sum256([]byte{byte(i), byte(i + 1)})
	}

	chunkSize := uint64(1024)
	size := uint64(5) * chunkSize

	var buf bytes.Buffer
	if err := WriteFixedIndex(&buf, size, chunkSize, digests); err != nil {
		t.Fatalf("WriteFixedIndex: %v", err)
	}

	header, _, err := ReadFixedIndex(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}

	// Verify checksum manually
	h := sha256.New()
	for _, d := range digests {
		h.Write(d[:])
	}
	var expected [32]byte
	copy(expected[:], h.Sum(nil))

	if header.IndexCsum != expected {
		t.Errorf("index checksum mismatch")
	}
}

func TestFixedIndexBadMagic(t *testing.T) {
	bad := make([]byte, fixedIndexHeaderSize+32)
	copy(bad[0:8], []byte("BADMAGIC"))

	_, _, err := ReadFixedIndex(bytes.NewReader(bad))
	if err == nil {
		t.Fatal("expected error for bad magic")
	}
}
