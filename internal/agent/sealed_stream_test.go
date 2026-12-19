package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestSealedStream_RoundTripAndHostileBounds(t *testing.T) {
	hdr := sealedStreamHeader{
		Version:    sealedStreamVersion,
		GOOS:       "linux",
		BackupType: "host",
		BackupID:   "nas",
		BackupTime: "2026-06-01T12:00:00Z",
		MetaHeader: metaHeader{V: metaVersion, OS: "linux"},
	}

	p1 := sha256.Sum256([]byte("piece-1"))
	p2 := sha256.Sum256([]byte("piece-2"))
	f1Sum := sha256.Sum256([]byte("file-1"))
	f2Sum := sha256.Sum256(nil)
	f3Sum := sha256.Sum256([]byte("non-utf8-file"))
	nonUTF8Path := "dir/bad-\xff\xfe.bin"

	var buf bytes.Buffer
	w := newSealedStreamWriter(&buf)
	if err := w.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePiece(p1, 100); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePiece(p2, 50); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFile("dir/a.txt", 120, f1Sum); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFile("dir/empty.txt", 0, f2Sum); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFile(nonUTF8Path, 30, f3Sum); err != nil {
		t.Fatal(err)
	}
	mode := uint32(0o640)
	if err := w.WriteMeta(metaEntry{Path: "dir", Kind: kindDir, Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteMeta(metaEntry{Path: "dir/a.txt", Kind: kindFile, Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteMeta(metaEntry{Path: nonUTF8Path, Kind: kindFile, Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var gotPieces int64
	var gotFiles []string
	var gotMetas int64
	r := newSealedStreamReader(bytes.NewReader(buf.Bytes()))
	summary, err := r.ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{
		OnPiece: func(idx int64, dig [32]byte, size int64, endOff int64) error {
			gotPieces++
			return nil
		},
		OnFile: func(idx int64, path string, size int64, sum [32]byte, startOff int64) error {
			gotFiles = append(gotFiles, path)
			return nil
		},
		OnMeta: func(e metaEntry) error {
			gotMetas++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if summary.PieceCount != 2 || summary.FileCount != 3 || summary.MetaCount != 3 || summary.TotalBytes != 150 {
		t.Fatalf("summary = %+v", summary)
	}
	if gotPieces != 2 || len(gotFiles) != 3 || gotMetas != 3 {
		t.Fatalf("counts pieces=%d files=%d metas=%d", gotPieces, len(gotFiles), gotMetas)
	}
	if gotFiles[2] != nonUTF8Path {
		t.Fatalf("non-UTF-8 path corrupted: got %x want %x", gotFiles[2], nonUTF8Path)
	}

	// Hostile / malformed streams must all be refused cleanly.
	t.Run("bad magic", func(t *testing.T) {
		bad := append([]byte(nil), buf.Bytes()...)
		bad[0] = 'X'
		if _, err := newSealedStreamReader(bytes.NewReader(bad)).ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted bad magic")
		}
	})

	t.Run("identity mismatch", func(t *testing.T) {
		_, err := newSealedStreamReader(bytes.NewReader(buf.Bytes())).ReadAll("host", "other-host", "2026-06-01T12:00:00Z", sealedStreamCallbacks{})
		if err == nil || !strings.Contains(err.Error(), "nas") {
			t.Fatalf("identity mismatch err = %v", err)
		}
	})

	t.Run("trailing data after trailer", func(t *testing.T) {
		extra := append(append([]byte(nil), buf.Bytes()...), byte(0x00))
		if _, err := newSealedStreamReader(bytes.NewReader(extra)).ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted trailing data after trailer")
		}
	})

	t.Run("truncated before trailer", func(t *testing.T) {
		trunc := buf.Bytes()[:len(buf.Bytes())-10]
		if _, err := newSealedStreamReader(bytes.NewReader(trunc)).ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted truncated stream")
		}
	})

	t.Run("forged oversized header length rejected before allocation", func(t *testing.T) {
		var forged bytes.Buffer
		forged.Write(sealedStreamMagic[:])
		forged.WriteByte(sealedRecHeader)
		_ = binary.Write(&forged, binary.LittleEndian, uint32(0xffffffff)) // 4 GiB claim
		if _, err := newSealedStreamReader(&forged).ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted forged 4 GiB header length")
		}
	})

	t.Run("forged oversized file path length rejected before allocation", func(t *testing.T) {
		var forged bytes.Buffer
		fw := newSealedStreamWriter(&forged)
		_ = fw.WriteHeader(hdr)
		_ = fw.bw.Flush()
		forged.WriteByte(sealedRecFile)
		_ = binary.Write(&forged, binary.LittleEndian, uint32(maxSealedPathBytes+1))
		if _, err := newSealedStreamReader(&forged).ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted oversized file path length")
		}
	})

	t.Run("forged oversized meta length rejected before allocation", func(t *testing.T) {
		var forged bytes.Buffer
		fw := newSealedStreamWriter(&forged)
		_ = fw.WriteHeader(hdr)
		_ = fw.bw.Flush()
		forged.WriteByte(sealedRecMeta)
		_ = binary.Write(&forged, binary.LittleEndian, uint32(maxMetaLine+1))
		if _, err := newSealedStreamReader(&forged).ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted oversized meta record length")
		}
	})

	t.Run("unsafe file path rejected", func(t *testing.T) {
		var forged bytes.Buffer
		fw := newSealedStreamWriter(&forged)
		_ = fw.WriteHeader(hdr)
		_ = fw.WritePiece(p1, 10)
		_ = fw.WriteFile("../escape", 10, f1Sum)
		_ = fw.Close()
		if _, err := newSealedStreamReader(&forged).ReadAll("host", "nas", "2026-06-01T12:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted unsafe ../escape path")
		}
	})
}

// TestSealedStream_Scale25MPieces5MFiles proves AC2: builds, encrypts across
// multi-part archive blobs, opens, validates, and reads back a sealed piece and
// file list of 25,000,000 pieces and 5,000,000 files (a 12 TB NAS scale),
// resolves a chosen -path near the end via binary search on pieces.bin, and
// proves peak live heap memory stays under a fixed bound.
func TestSealedStream_Scale25MPieces5MFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 25M pieces / 5M files scale test in -short mode")
	}

	const (
		totalPieces = 25_000_000
		totalFiles  = 5_000_000
		pieceSize   = int64(512 << 10) // 512 KiB per piece => 12.2 TiB virtual stream
		fileSize    = int64(5) * pieceSize
		targetIdx   = totalFiles - 10
		heapBound   = 256 << 20 // 256 MiB fixed bound
	)

	var peakHeap uint64
	sampleHeap := func() {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > peakHeap {
			peakHeap = ms.HeapAlloc
		}
	}

	dir := t.TempDir()
	var key chunkfmt.SealKey
	key[0] = 0x42
	salt, err := chunkfmt.NewSealSalt()
	if err != nil {
		t.Fatal(err)
	}

	// Stream 25,000,000 pieces and 5,000,000 files directly through an io.Pipe
	// into chunkfmt.SealArchiveStream (no full uncompressed archive on disk or in RAM).
	pr, pw := io.Pipe()
	writeErrCh := make(chan error, 1)
	go func() {
		w := newSealedStreamWriter(pw)
		hdr := sealedStreamHeader{
			Version:    sealedStreamVersion,
			GOOS:       "linux",
			BackupType: "host",
			BackupID:   "nas-12tb",
			BackupTime: "2026-06-01T12:00:00Z",
			MetaHeader: metaHeader{V: metaVersion, OS: "linux"},
		}
		if err := w.WriteHeader(hdr); err != nil {
			_ = pw.CloseWithError(err)
			writeErrCh <- err
			return
		}
		var dig [32]byte
		for i := 0; i < totalPieces; i++ {
			binary.LittleEndian.PutUint64(dig[0:8], uint64(i))
			if err := w.WritePiece(dig, pieceSize); err != nil {
				_ = pw.CloseWithError(err)
				writeErrCh <- err
				return
			}
			if i > 0 && i%5_000_000 == 0 {
				sampleHeap()
			}
		}
		var pathBuf [24]byte
		copy(pathBuf[:], "nas/f0000000")
		var fSum [32]byte
		for i := 0; i < totalFiles; i++ {
			v := i
			for pos := 11; pos >= 5; pos-- {
				pathBuf[pos] = byte('0' + v%10)
				v /= 10
			}
			binary.LittleEndian.PutUint64(fSum[0:8], uint64(i))
			if err := w.WriteFile(string(pathBuf[:12]), fileSize, fSum); err != nil {
				_ = pw.CloseWithError(err)
				writeErrCh <- err
				return
			}
			if i > 0 && i%1_000_000 == 0 {
				sampleHeap()
			}
		}
		err := w.Close()
		_ = pw.CloseWithError(err)
		writeErrCh <- err
	}()

	partFiles := map[int]string{}
	hdrBytes, err := chunkfmt.SealArchiveStream(key, salt[:], 600_000, pr, dir, func(partNum int, sealedPart []byte) error {
		p := filepath.Join(dir, chunkfmt.SealArchivePartName(partNum))
		partFiles[partNum] = p
		return os.WriteFile(p, sealedPart, 0o600)
	})
	wErr := <-writeErrCh
	if wErr != nil {
		t.Fatalf("stream write: %v", wErr)
	}
	if err != nil {
		t.Fatalf("SealArchiveStream: %v", err)
	}
	sampleHeap()
	t.Logf("sealed %d pieces + %d files into %d encrypted part(s); peak live heap = %.1f MiB",
		totalPieces, totalFiles, len(partFiles), float64(peakHeap)/(1<<20))

	// Open the encrypted multi-part archive stream, spill pieces.bin on disk,
	// scan all 5,000,000 files for a target -path, and resolve its exact pieces.
	rc, err := chunkfmt.OpenArchiveStream(key, hdrBytes, func(i int) ([]byte, error) {
		return os.ReadFile(partFiles[i])
	})
	if err != nil {
		t.Fatalf("OpenArchiveStream: %v", err)
	}
	defer rc.Close()

	pieceDisk, err := newSealedPieceIndexDisk(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer pieceDisk.Close()

	const targetPath = "nas/f4999990"
	var (
		foundTarget bool
		targetStart int64
		targetSize  int64
		targetSum   [32]byte
	)

	summary, err := newSealedStreamReader(rc).ReadAll("host", "nas-12tb", "2026-06-01T12:00:00Z", sealedStreamCallbacks{
		OnPiece: func(idx int64, dig [32]byte, size int64, endOff int64) error {
			if idx > 0 && idx%5_000_000 == 0 {
				sampleHeap()
			}
			return pieceDisk.Append(uint64(endOff), dig)
		},
		OnFile: func(idx int64, p string, size int64, sum [32]byte, startOff int64) error {
			if idx > 0 && idx%1_000_000 == 0 {
				sampleHeap()
			}
			if p == targetPath {
				foundTarget = true
				targetStart = startOff
				targetSize = size
				targetSum = sum
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := pieceDisk.Flush(); err != nil {
		t.Fatal(err)
	}
	sampleHeap()

	if summary.PieceCount != totalPieces || summary.FileCount != totalFiles || summary.TotalBytes != totalPieces*pieceSize {
		t.Fatalf("summary = %+v", summary)
	}
	if !foundTarget || targetSize != fileSize {
		t.Fatalf("target %s not found (found=%v size=%d)", targetPath, foundTarget, targetSize)
	}
	wantTargetSum := uint64(targetIdx)
	if got := binary.LittleEndian.Uint64(targetSum[0:8]); got != wantTargetSum {
		t.Fatalf("target sum id = %d, want %d", got, wantTargetSum)
	}

	// Verify -path piece resolution via O(log P) binary search on pieces.bin.
	slices, err := pieceDisk.LookupRange(targetStart, targetSize)
	if err != nil {
		t.Fatalf("LookupRange: %v", err)
	}
	if len(slices) != 5 {
		t.Fatalf("got %d piece slices for %s, want 5", len(slices), targetPath)
	}
	for j, sl := range slices {
		wantPieceIdx := uint64(targetIdx*5 + j)
		gotDig, err := hex.DecodeString(sl.PieceID)
		if err != nil || len(gotDig) != 32 {
			t.Fatalf("slice %d bad piece id %q", j, sl.PieceID)
		}
		if binary.LittleEndian.Uint64(gotDig[0:8]) != wantPieceIdx || sl.From != 0 || sl.To != pieceSize || sl.PieceSize != pieceSize {
			t.Fatalf("slice %d mismatch: %+v want pieceIdx=%d", j, sl, wantPieceIdx)
		}
	}

	sampleHeap()
	t.Logf("read back 25M pieces + 5M files + resolved -path %s; peak live heap = %.1f MiB (bound = %d MiB)",
		targetPath, float64(peakHeap)/(1<<20), heapBound/(1<<20))
	if peakHeap > heapBound {
		t.Fatalf("peak live heap %d bytes (%.1f MiB) exceeded bound %d bytes", peakHeap, float64(peakHeap)/(1<<20), heapBound)
	}
}
