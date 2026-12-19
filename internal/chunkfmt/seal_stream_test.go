package chunkfmt

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

func TestSealStreamLayoutAndUnlimitedPartNumbers(t *testing.T) {
	if PathFormatSealedStream != 4 {
		t.Fatalf("PathFormatSealedStream = %d, want 4", PathFormatSealedStream)
	}
	if !IsSealedPathFormat(PathFormatSealed) || !IsSealedPathFormat(PathFormatSealedStream) {
		t.Fatal("IsSealedPathFormat must accept formats 3 and 4")
	}
	for _, pf := range []int{-1, 0, 1, 2, 5, 99} {
		if IsSealedPathFormat(pf) {
			t.Errorf("IsSealedPathFormat(%d) = true, want false", pf)
		}
	}

	// Archive part names above the old 1000 cap must round-trip canonically.
	for _, i := range []int{1, 999, 1000, 1001, 9999, 10000, 123456} {
		name := SealArchivePartName(i)
		got, ok := SealArchivePartIndex(name)
		if !ok || got != i {
			t.Errorf("SealArchivePartIndex(%q) = (%d, %v), want (%d, true)", name, got, ok, i)
		}
		if !IsSealedLayoutName(name) {
			t.Errorf("IsSealedLayoutName(%q) = false, want true", name)
		}
	}
	for _, bad := range []string{
		"seal-archive-0000.blob",
		"seal-archive-00001.blob",
		"seal-archive-010000.blob",
		"seal-archive-1.blob",
		"seal-archive-99999999999999999999999.blob",
	} {
		if n, ok := SealArchivePartIndex(bad); ok {
			t.Errorf("SealArchivePartIndex(%q) = (%d, true), want false", bad, n)
		}
	}

	// Split piece index part names must round-trip canonically and be recognized as sealed layout files.
	if got := SealIndexPartName(1); got != `seal\pieces-0001.didx` {
		t.Fatalf("SealIndexPartName(1) = %q", got)
	}
	if got := SealIndexPartName(10000); got != `seal\pieces-10000.didx` {
		t.Fatalf("SealIndexPartName(10000) = %q", got)
	}
	for _, i := range []int{1, 2, 1000, 9999, 10000, 54321} {
		name := SealIndexPartName(i)
		got, ok := SealIndexPartIndex(name)
		if !ok || got != i {
			t.Errorf("SealIndexPartIndex(%q) = (%d, %v), want (%d, true)", name, got, ok, i)
		}
		if !IsSealedIndexName(name) {
			t.Errorf("IsSealedIndexName(%q) = false, want true", name)
		}
		if !IsSealedLayoutName(name) {
			t.Errorf("IsSealedLayoutName(%q) = false, want true", name)
		}
	}
	if !IsSealedIndexName(SealIndexFile) {
		t.Fatalf("IsSealedIndexName(%q) = false, want true", SealIndexFile)
	}
	for _, bad := range []string{
		"",
		`seal\pieces-0000.didx`,
		`seal\pieces-1.didx`,
		`seal\pieces-00001.didx`,
		`seal\pieces-010000.didx`,
		`seal\pieces-abcd.didx`,
		`seal/pieces-0001.didx`,
		`seal\pieces-0001.blob`,
		`seal\pieces-99999999999999999999999.didx`,
	} {
		if n, ok := SealIndexPartIndex(bad); ok {
			t.Errorf("SealIndexPartIndex(%q) = (%d, true), want false", bad, n)
		}
		if IsSealedIndexName(bad) {
			t.Errorf("IsSealedIndexName(%q) = true, want false", bad)
		}
	}

	// ParseSealHeader must accept ArchiveParts > 1000 while still rejecting <= 0.
	k := testSealKey()
	salt := testSealSalt()
	archSalt := testSealSalt()
	archSalt[0] ^= 1
	pub, _ := k.CheckKeyPair()
	for _, parts := range []int{1001, 25000} {
		raw, err := json.Marshal(SealHeader{
			Format:         sealFormatV1,
			KDF:            sealKDFPBKDF2SHA256,
			Iterations:     600_000,
			Salt:           salt[:],
			ArchiveSalt:    archSalt[:],
			CheckPublicKey: pub,
			ArchiveParts:   parts,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseSealHeader(raw)
		if err != nil {
			t.Fatalf("ParseSealHeader(ArchiveParts=%d): %v", parts, err)
		}
		if got.ArchiveParts != parts {
			t.Fatalf("ArchiveParts = %d, want %d", got.ArchiveParts, parts)
		}
	}
}

func TestSealAndOpenArchiveStream_MultiPartAndOverOldCaps(t *testing.T) {
	oldPartSize := sealArchivePartSize
	oldDecomp := sealArchiveMaxDecompressed
	sealArchivePartSize = 256
	sealArchiveMaxDecompressed = 16 << 10 // streaming must NOT enforce this old whole-archive cap
	defer func() {
		sealArchivePartSize = oldPartSize
		sealArchiveMaxDecompressed = oldDecomp
	}()

	k := testSealKey()
	salt := testSealSalt()

	// Create > 260 KiB of incompressible data so at 256 B/part it exceeds 1,000 parts AND 16 KiB decompressed!
	plain := make([]byte, 270*1024)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}

	parts := map[int][]byte{}
	hdrBytes, err := SealArchiveStream(k, salt[:], 600_000, bytes.NewReader(plain), t.TempDir(), func(partNum int, sealedPart []byte) error {
		parts[partNum] = append([]byte(nil), sealedPart...)
		return nil
	})
	if err != nil {
		t.Fatalf("SealArchiveStream: %v", err)
	}
	hdr, err := ParseSealHeader(hdrBytes)
	if err != nil {
		t.Fatalf("ParseSealHeader: %v", err)
	}
	if hdr.ArchiveParts <= 1000 {
		t.Fatalf("ArchiveParts = %d, want > 1000", hdr.ArchiveParts)
	}
	if len(parts) != hdr.ArchiveParts {
		t.Fatalf("emitted %d parts, header declares %d", len(parts), hdr.ArchiveParts)
	}

	rc, err := OpenArchiveStream(k, hdrBytes, func(i int) ([]byte, error) {
		p, ok := parts[i]
		if !ok {
			return nil, errors.New("missing part")
		}
		return p, nil
	})
	if err != nil {
		t.Fatalf("OpenArchiveStream: %v", err)
	}
	got, err := io.ReadAll(rc)
	closeErr := rc.Close()
	if err != nil {
		t.Fatalf("read archive stream: %v", err)
	}
	if closeErr != nil {
		t.Fatalf("close archive stream: %v", closeErr)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("stream round-trip mismatch: got %d bytes, want %d", len(got), len(plain))
	}

	// Hostile server protections must all remain active on OpenArchiveStream.
	otherKey := k
	otherKey[0] ^= 0xff
	if _, err := OpenArchiveStream(otherKey, hdrBytes, func(i int) ([]byte, error) { return parts[i], nil }); err == nil {
		t.Error("OpenArchiveStream accepted wrong key")
	}

	// Swapped parts refused.
	rcSwap, err := OpenArchiveStream(k, hdrBytes, func(i int) ([]byte, error) {
		if i == 1 {
			return parts[2], nil
		}
		if i == 2 {
			return parts[1], nil
		}
		return parts[i], nil
	})
	if err == nil {
		_, rerr := io.ReadAll(rcSwap)
		_ = rcSwap.Close()
		if rerr == nil {
			t.Error("OpenArchiveStream accepted swapped parts")
		}
	}

	// Oversized single part refused.
	rcBig, err := OpenArchiveStream(k, hdrBytes, func(i int) ([]byte, error) {
		if i == 1 {
			return make([]byte, sealArchivePartSize+1024), nil
		}
		return parts[i], nil
	})
	if err == nil {
		_, rerr := io.ReadAll(rcBig)
		_ = rcBig.Close()
		if rerr == nil {
			t.Error("OpenArchiveStream accepted oversized single part")
		}
	}

	// Modified seal.blob header bytes refused by AAD.
	changedHdr := append(append([]byte(nil), hdrBytes...), ' ')
	rcHdr, err := OpenArchiveStream(k, changedHdr, func(i int) ([]byte, error) { return parts[i], nil })
	if err == nil {
		_, rerr := io.ReadAll(rcHdr)
		_ = rcHdr.Close()
		if rerr == nil {
			t.Error("OpenArchiveStream accepted modified header bytes")
		}
	}
}
