package chunkfmt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func TestBuzhashDeterministic(t *testing.T) {
	data := make([]byte, 16*1024*1024) // 16 MB
	rand.Read(data)

	c1 := NewChunker(defaultAvgChunkSize)
	chunks1 := c1.Scan(data)

	c2 := NewChunker(defaultAvgChunkSize)
	chunks2 := c2.Scan(data)

	if len(chunks1) != len(chunks2) {
		t.Fatalf("non-deterministic: got %d chunks first time, %d second time", len(chunks1), len(chunks2))
	}

	for i := range chunks1 {
		if chunks1[i].Offset != chunks2[i].Offset || chunks1[i].Length != chunks2[i].Length {
			t.Fatalf("chunk %d differs: offset %d/%d length %d/%d",
				i, chunks1[i].Offset, chunks2[i].Offset, chunks1[i].Length, chunks2[i].Length)
		}
		if chunks1[i].Digest != chunks2[i].Digest {
			t.Fatalf("chunk %d has different digest", i)
		}
	}
}

func TestBuzhashMinMaxEnforcement(t *testing.T) {
	avgSize := int64(defaultAvgChunkSize)
	minSize := avgSize / 4
	maxSize := avgSize * 4

	data := make([]byte, 64*1024*1024) // 64 MB
	rand.Read(data)

	c := NewChunker(avgSize)
	chunks := c.Scan(data)

	if len(chunks) < 2 {
		t.Fatalf("expected multiple chunks from 64MB data, got %d", len(chunks))
	}

	// All chunks except the last must respect min/max bounds
	for i, chunk := range chunks[:len(chunks)-1] {
		if chunk.Length < minSize {
			t.Errorf("chunk %d length %d < min %d", i, chunk.Length, minSize)
		}
		if chunk.Length > maxSize {
			t.Errorf("chunk %d length %d > max %d", i, chunk.Length, maxSize)
		}
	}
}

func TestBuzhashDigestsCorrect(t *testing.T) {
	data := make([]byte, 8*1024*1024)
	rand.Read(data)

	c := NewChunker(defaultAvgChunkSize)
	chunks := c.Scan(data)

	for i, chunk := range chunks {
		expected := sha256.Sum256(data[chunk.Offset : chunk.Offset+chunk.Length])
		if chunk.Digest != expected {
			t.Errorf("chunk %d digest mismatch", i)
		}
	}
}

func TestBuzhashCoversAllData(t *testing.T) {
	data := make([]byte, 20*1024*1024)
	rand.Read(data)

	c := NewChunker(defaultAvgChunkSize)
	chunks := c.Scan(data)

	var totalLen int64
	for i, chunk := range chunks {
		if chunk.Offset != totalLen {
			t.Fatalf("chunk %d offset %d != expected %d", i, chunk.Offset, totalLen)
		}
		totalLen += chunk.Length
	}
	if totalLen != int64(len(data)) {
		t.Fatalf("chunks cover %d bytes, data is %d bytes", totalLen, len(data))
	}
}

func TestBuzhashConstantData(t *testing.T) {
	// All-zeros stream should still produce chunks at max size
	avgSize := int64(defaultAvgChunkSize)
	maxSize := avgSize * 4
	data := make([]byte, maxSize*3)

	c := NewChunker(avgSize)
	chunks := c.Scan(data)

	if len(chunks) == 0 {
		t.Fatal("got zero chunks")
	}

	// For constant data, chunks should be at max size (except last)
	for i, chunk := range chunks[:len(chunks)-1] {
		if chunk.Length != maxSize {
			t.Errorf("chunk %d: expected max size %d, got %d", i, maxSize, chunk.Length)
		}
	}
}

func TestBuzhashScanReader(t *testing.T) {
	data := make([]byte, 8*1024*1024)
	rand.Read(data)

	c := NewChunker(defaultAvgChunkSize)
	infos, chunkData, err := c.ScanReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	if len(infos) != len(chunkData) {
		t.Fatalf("info count %d != data count %d", len(infos), len(chunkData))
	}

	for i, info := range infos {
		if int64(len(chunkData[i])) != info.Length {
			t.Errorf("chunk %d: data len %d != info.Length %d", i, len(chunkData[i]), info.Length)
		}
		digest := sha256.Sum256(chunkData[i])
		if digest != info.Digest {
			t.Errorf("chunk %d: digest mismatch from ScanReader", i)
		}
	}
}
