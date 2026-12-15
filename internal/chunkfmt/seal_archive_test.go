package chunkfmt

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
)

func TestSealAndOpenArchiveMultiPart(t *testing.T) {
	oldPartSize := sealArchivePartSize
	sealArchivePartSize = 4096
	defer func() { sealArchivePartSize = oldPartSize }()

	k := testSealKey()
	salt := testSealSalt()

	// Make enough incompressible data to span several parts.
	plain := make([]byte, 20000)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}

	hdrBytes, parts, err := SealArchive(k, salt[:], 600_000, plain)
	if err != nil {
		t.Fatalf("SealArchive: %v", err)
	}
	if len(parts) < 3 {
		t.Fatalf("expected at least 3 parts, got %d", len(parts))
	}
	hdr, err := ParseSealHeader(hdrBytes)
	if err != nil {
		t.Fatalf("ParseSealHeader: %v", err)
	}
	if hdr.ArchiveParts != len(parts) {
		t.Fatalf("ArchiveParts = %d, len(parts) = %d", hdr.ArchiveParts, len(parts))
	}

	var fetched []int
	got, err := OpenArchive(k, hdrBytes, func(i int) ([]byte, error) {
		fetched = append(fetched, i)
		if i < 1 || i > len(parts) {
			return nil, errors.New("out of range")
		}
		return parts[i-1], nil
	})
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("archive round trip mismatch")
	}
	if len(fetched) != len(parts) {
		t.Fatalf("fetched %v, want 1..%d", fetched, len(parts))
	}

	// Two archives of the same plaintext get different archive salts.
	hdrBytes2, parts2, err := SealArchive(k, salt[:], 600_000, plain)
	if err != nil {
		t.Fatalf("SealArchive second: %v", err)
	}
	hdr2, err := ParseSealHeader(hdrBytes2)
	if err != nil {
		t.Fatalf("ParseSealHeader second: %v", err)
	}
	if bytes.Equal(hdr.ArchiveSalt, hdr2.ArchiveSalt) {
		t.Fatal("two archives shared the same archive_salt")
	}

	// Wrong key refused.
	otherKey := k
	otherKey[0] ^= 0xff
	if _, err := OpenArchive(otherKey, hdrBytes, func(i int) ([]byte, error) { return parts[i-1], nil }); err == nil {
		t.Error("OpenArchive accepted wrong key")
	}

	// Changed header byte (e.g. extra whitespace, still valid JSON!) refused by AAD.
	changedHdr := append(append([]byte(nil), hdrBytes...), ' ')
	if _, err := OpenArchive(k, changedHdr, func(i int) ([]byte, error) { return parts[i-1], nil }); err == nil {
		t.Error("OpenArchive accepted modified seal.blob bytes")
	}

	// Swapped parts refused.
	if _, err := OpenArchive(k, hdrBytes, func(i int) ([]byte, error) {
		if i == 1 {
			return parts[1], nil
		}
		if i == 2 {
			return parts[0], nil
		}
		return parts[i-1], nil
	}); err == nil {
		t.Error("OpenArchive accepted swapped parts")
	}

	// Dropped part refused.
	if _, err := OpenArchive(k, hdrBytes, func(i int) ([]byte, error) {
		if i == len(parts) {
			return nil, errors.New("missing")
		}
		return parts[i-1], nil
	}); err == nil {
		t.Error("OpenArchive accepted dropped part")
	}

	// Added part: header bumped to N+1 with extra copy of last part refused by AAD.
	hdrExtra := hdr
	hdrExtra.ArchiveParts = len(parts) + 1
	if _, err := OpenArchive(k, mustMarshalJSON(t, hdrExtra), func(i int) ([]byte, error) {
		if i <= len(parts) {
			return parts[i-1], nil
		}
		return parts[len(parts)-1], nil
	}); err == nil {
		t.Error("OpenArchive accepted added part")
	}

	// Part from another backup's archive refused.
	if _, err := OpenArchive(k, hdrBytes, func(i int) ([]byte, error) {
		if i == 1 {
			return parts2[0], nil
		}
		return parts[i-1], nil
	}); err == nil {
		t.Error("OpenArchive accepted part from another archive")
	}
}

func TestOpenArchiveDecompressionBomb(t *testing.T) {
	oldCap := sealArchiveMaxDecompressed
	defer func() { sealArchiveMaxDecompressed = oldCap }()

	k := testSealKey()
	salt := testSealSalt()

	// Seal 2 MiB of zeros (highly compressible), then lower the decode cap to 64 KiB.
	bomb := make([]byte, 2<<20)
	hdrBytes, parts, err := SealArchive(k, salt[:], 600_000, bomb)
	if err != nil {
		t.Fatalf("SealArchive(zeros): %v", err)
	}

	sealArchiveMaxDecompressed = 64 << 10
	if _, err := OpenArchive(k, hdrBytes, func(i int) ([]byte, error) {
		return parts[i-1], nil
	}); err == nil {
		t.Fatal("OpenArchive accepted archive decompressing past cap")
	}
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
