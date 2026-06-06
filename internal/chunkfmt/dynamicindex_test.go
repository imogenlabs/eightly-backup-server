package chunkfmt

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestDynamicIndexRoundTrip(t *testing.T) {
	entries := []DynamicEntry{
		{EndOffset: 1000, Digest: sha256.Sum256([]byte("chunk1"))},
		{EndOffset: 3500, Digest: sha256.Sum256([]byte("chunk2"))},
		{EndOffset: 7000, Digest: sha256.Sum256([]byte("chunk3"))},
	}

	var buf bytes.Buffer
	if err := WriteDynamicIndex(&buf, entries); err != nil {
		t.Fatalf("WriteDynamicIndex: %v", err)
	}

	header, readEntries, err := ReadDynamicIndex(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadDynamicIndex: %v", err)
	}

	if header.Magic != DynamicIndexMagic {
		t.Errorf("magic mismatch: got %x", header.Magic)
	}
	if len(readEntries) != len(entries) {
		t.Fatalf("entry count: got %d want %d", len(readEntries), len(entries))
	}
	for i := range entries {
		if readEntries[i].EndOffset != entries[i].EndOffset {
			t.Errorf("entry %d offset: got %d want %d", i, readEntries[i].EndOffset, entries[i].EndOffset)
		}
		if readEntries[i].Digest != entries[i].Digest {
			t.Errorf("entry %d digest mismatch", i)
		}
	}
}

func TestDynamicIndexChecksum(t *testing.T) {
	entries := []DynamicEntry{
		{EndOffset: 500, Digest: sha256.Sum256([]byte("a"))},
		{EndOffset: 1200, Digest: sha256.Sum256([]byte("b"))},
	}

	var buf bytes.Buffer
	if err := WriteDynamicIndex(&buf, entries); err != nil {
		t.Fatal(err)
	}

	header, _, err := ReadDynamicIndex(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}

	// Verify checksum matches what we'd compute
	h := sha256.New()
	entryBuf := make([]byte, dynamicEntrySize)
	for _, e := range entries {
		putU64LE(entryBuf[0:8], e.EndOffset)
		copy(entryBuf[8:40], e.Digest[:])
		h.Write(entryBuf)
	}
	var expected [32]byte
	copy(expected[:], h.Sum(nil))

	if header.IndexCsum != expected {
		t.Errorf("index checksum mismatch")
	}
}

func TestDynamicIndexBadMagic(t *testing.T) {
	bad := make([]byte, dynamicIndexHeaderSize)
	copy(bad[0:8], []byte("NOTVALID"))

	_, _, err := ReadDynamicIndex(bytes.NewReader(bad))
	if err == nil {
		t.Fatal("expected error for bad magic")
	}
}

func TestDynamicIndexEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteDynamicIndex(&buf, nil); err != nil {
		t.Fatal(err)
	}

	_, entries, err := ReadDynamicIndex(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries, got %d", len(entries))
	}
}

func putU64LE(b []byte, v uint64) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
	b[4] = byte(v >> 32)
	b[5] = byte(v >> 40)
	b[6] = byte(v >> 48)
	b[7] = byte(v >> 56)
}
