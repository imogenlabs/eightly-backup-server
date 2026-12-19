package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestMetaPartIndex_UnlimitedCanonical(t *testing.T) {
	for _, i := range []int{0, 1, 9998, 9999, 10000, 123455} {
		name := metaPartName(i)
		got, ok := metaPartIndex(name)
		if !ok || got != i {
			t.Errorf("metaPartIndex(%q) = (%d, %v), want (%d, true)", name, got, ok, i)
		}
	}
	for _, bad := range []string{
		"",
		"ebs-meta-0000.blob",
		"ebs-meta-00001.blob",
		"ebs-meta-010000.blob",
		"ebs-meta-1.blob",
		"ebs-meta-abcd.blob",
		"ebs-meta-99999999999999999999999.blob",
	} {
		if idx, ok := metaPartIndex(bad); ok {
			t.Errorf("metaPartIndex(%q) = (%d, true), want false", bad, idx)
		}
	}
}

func TestMetaStream_Over9999PartsAndLazyPartReader(t *testing.T) {
	oldPartSize := metaPartSize
	metaPartSize = 32 // tiny part size to exercise > 9,999 parts quickly
	defer func() { metaPartSize = oldPartSize }()

	parts := map[int][]byte{}
	w, err := newMetaStreamWriter(metaHeader{OS: "linux"}, func(partIdx int, partData []byte) error {
		parts[partIdx] = append([]byte(nil), partData...)
		return nil
	})
	if err != nil {
		t.Fatalf("newMetaStreamWriter: %v", err)
	}

	const count = 40_000
	mode := uint32(0o644)
	for i := 0; i < count; i++ {
		e := metaEntry{
			Path:  fmt.Sprintf("dir-%04d/file-%08x.dat", i%1000, i*2654435761),
			Kind:  kindFile,
			Mode:  &mode,
			MTime: int64(i) * 1000,
		}
		if err := w.WriteEntry(e); err != nil {
			t.Fatalf("WriteEntry(%d): %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(parts) <= 9999 {
		t.Fatalf("parts = %d, want > 9999 to prove old maxMetaParts cap is gone", len(parts))
	}

	manifestParts := make(map[int]chunkfmt.ManifestFile, len(parts))
	for i, data := range parts {
		sum := sha256.Sum256(data)
		manifestParts[i] = chunkfmt.ManifestFile{
			Filename: metaPartName(i),
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		}
	}

	var fetched int
	pr, err := newMetaPartStreamReader(manifestParts, func(name string) ([]byte, error) {
		idx, ok := metaPartIndex(name)
		if !ok {
			return nil, fmt.Errorf("bad part %s", name)
		}
		fetched++
		return parts[idx], nil
	})
	if err != nil {
		t.Fatalf("newMetaPartStreamReader: %v", err)
	}

	var gotCount int
	hdr, err := decodeMetaStream(pr, func(e metaEntry) error {
		gotCount++
		return nil
	})
	if err != nil {
		t.Fatalf("decodeMetaStream: %v", err)
	}
	if hdr.OS != "linux" || gotCount != count || fetched != len(parts) {
		t.Fatalf("hdr=%+v gotCount=%d (want %d) fetched=%d (want %d)", hdr, gotCount, count, fetched, len(parts))
	}
}

func TestMetaStream_HostileBoundsStayEnforced(t *testing.T) {
	// Single entry over maxMetaLine refused on write.
	w, err := newMetaStreamWriter(metaHeader{OS: "linux"}, func(int, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	big := metaEntry{Path: "f", Kind: kindFile, Xattrs: map[string][]byte{"user.x": make([]byte, maxMetaLine)}}
	if err := w.WriteEntry(big); !errors.Is(err, errMetaTooLarge) {
		t.Fatalf("WriteEntry oversize err = %v, want errMetaTooLarge", err)
	}
	_ = w.Close()

	// Oversized single part refused by metaPartStreamReader.
	oldMaxPart := maxMetaPartDownload
	maxMetaPartDownload = 64
	defer func() { maxMetaPartDownload = oldMaxPart }()

	oversizedPart := bytes.Repeat([]byte("x"), 65)
	sum := sha256.Sum256(oversizedPart)
	pr, err := newMetaPartStreamReader(map[int]chunkfmt.ManifestFile{
		0: {Filename: metaPartName(0), Size: 65, CSum: hex.EncodeToString(sum[:])},
	}, func(string) ([]byte, error) {
		return oversizedPart, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(pr); !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("oversized meta part err = %v, want errResponseTooLarge", err)
	}

	// Bad checksum refused by metaPartStreamReader.
	maxMetaPartDownload = oldMaxPart
	goodPart := []byte("hello")
	prBadSum, err := newMetaPartStreamReader(map[int]chunkfmt.ManifestFile{
		0: {Filename: metaPartName(0), Size: int64(len(goodPart)), CSum: strings.Repeat("0", 64)},
	}, func(string) ([]byte, error) {
		return goodPart, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(prBadSum); err == nil {
		t.Fatal("metaPartStreamReader accepted bad checksum")
	}

	// Malformed entry inside stream refused by decodeMetaStream.
	var buf bytes.Buffer
	wBad, err := newMetaStreamWriter(metaHeader{OS: "linux"}, func(_ int, data []byte) error {
		buf.Write(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := wBad.WriteEntry(metaEntry{Path: "../escape", Kind: kindFile}); err != nil {
		t.Fatal(err)
	}
	if err := wBad.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeMetaStream(&buf, func(metaEntry) error { return nil }); err == nil {
		t.Fatal("decodeMetaStream accepted unsafe path ../escape")
	}
}

// TestMetaStream_ScaleOver20MillionEntries proves AC3: normal backup metadata
// has no fixed entry/part/byte cap and streams more than 20,000,000 entries
// with peak heap memory staying under a fixed bound.
func TestMetaStream_ScaleOver20MillionEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 20M-entry metadata scale test in -short mode")
	}

	const (
		totalEntries = 20_000_100
		heapBound    = 256 << 20 // 256 MiB fixed bound
	)

	dir := t.TempDir()
	var partPaths []string
	w, err := newMetaStreamWriter(metaHeader{OS: "linux"}, func(partIdx int, partData []byte) error {
		p := filepath.Join(dir, metaPartName(partIdx))
		partPaths = append(partPaths, p)
		return os.WriteFile(p, partData, 0o600)
	})
	if err != nil {
		t.Fatalf("newMetaStreamWriter: %v", err)
	}

	var peakHeap uint64
	sampleHeap := func() {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > peakHeap {
			peakHeap = ms.HeapAlloc
		}
	}

	mode := uint32(0o644)
	var nameBuf [32]byte
	copy(nameBuf[:], "d/f00000000")
	for i := 0; i < totalEntries; i++ {
		// Fast decimal formatting into nameBuf[3:11] without heap allocation.
		v := i
		for pos := 10; pos >= 3; pos-- {
			nameBuf[pos] = byte('0' + v%10)
			v /= 10
		}
		if err := w.WriteEntry(metaEntry{
			Path: string(nameBuf[:11]),
			Kind: kindFile,
			Mode: &mode,
		}); err != nil {
			t.Fatalf("WriteEntry(%d): %v", i, err)
		}
		if i > 0 && i%5_000_000 == 0 {
			sampleHeap()
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sampleHeap()
	t.Logf("wrote %d metadata entries across %d part(s); peak live heap = %.1f MiB",
		totalEntries, len(partPaths), float64(peakHeap)/(1<<20))

	// Stream all parts back lazily one file at a time.
	var files []io.Reader
	var closers []io.Closer
	for _, p := range partPaths {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		closers = append(closers, f)
	}
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()

	var readCount int
	hdr, err := decodeMetaStream(io.MultiReader(files...), func(e metaEntry) error {
		readCount++
		if readCount%5_000_000 == 0 {
			sampleHeap()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("decodeMetaStream: %v", err)
	}
	sampleHeap()
	if hdr.OS != "linux" || readCount != totalEntries {
		t.Fatalf("hdr=%+v readCount=%d, want %d", hdr, readCount, totalEntries)
	}
	t.Logf("read back %d metadata entries; peak live heap = %.1f MiB (bound = %d MiB)",
		readCount, float64(peakHeap)/(1<<20), heapBound/(1<<20))
	if peakHeap > heapBound {
		t.Fatalf("peak heap %d bytes (%.1f MiB) exceeded bound %d bytes", peakHeap, float64(peakHeap)/(1<<20), heapBound)
	}
}
