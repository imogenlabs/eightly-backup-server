package chunkfmt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/klauspost/compress/zstd"
)

const (
	sealFormatV1        = "ebs-sealed-v1"
	sealKDFPBKDF2SHA256 = "pbkdf2-sha256"
	maxSealHeaderBytes  = 64 << 10 // 64 KiB
)

// Package variables so tests can shrink limits without allocating gigabytes.
var (
	sealArchivePartSize        = 64 << 20       // 64 MiB compressed bytes per part
	sealArchiveMaxDecompressed = int64(1 << 30) // 1 GiB decompressed archive JSON
	sealArchiveDecoderMemory   = uint64(64 << 20)
)

// SealHeader is the cleartext JSON stored in seal.blob for a sealed backup.
type SealHeader struct {
	Format         string `json:"format"`
	KDF            string `json:"kdf"`
	Iterations     int    `json:"iterations"`
	Salt           []byte `json:"salt"`
	ArchiveSalt    []byte `json:"archive_salt"`
	CheckPublicKey []byte `json:"check_public_key"`
	ArchiveParts   int    `json:"archive_parts"`
}

// ParseSealHeader parses and validates seal.blob bytes. It refuses headers
// larger than 64 KiB, unknown JSON fields, trailing data, and out-of-range
// fields.
func ParseSealHeader(data []byte) (SealHeader, error) {
	var h SealHeader
	if len(data) == 0 {
		return h, errors.New("seal header is empty")
	}
	if len(data) > maxSealHeaderBytes {
		return h, fmt.Errorf("seal header %d bytes exceeds limit %d", len(data), maxSealHeaderBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return h, fmt.Errorf("parse seal header: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return h, errors.New("parse seal header: unexpected trailing data")
	}
	if err := validateSealHeader(h); err != nil {
		return SealHeader{}, err
	}
	return h, nil
}

func validateSealHeader(h SealHeader) error {
	if h.Format != sealFormatV1 {
		return fmt.Errorf("unsupported seal header format %q", h.Format)
	}
	if h.KDF != sealKDFPBKDF2SHA256 {
		return fmt.Errorf("unsupported seal KDF %q", h.KDF)
	}
	if h.Iterations < sealMinIterations || h.Iterations > sealMaxIterations {
		return fmt.Errorf("seal header iterations %d outside allowed range %d..%d", h.Iterations, sealMinIterations, sealMaxIterations)
	}
	if len(h.Salt) != sealSaltSize {
		return fmt.Errorf("seal header salt must be %d bytes, got %d", sealSaltSize, len(h.Salt))
	}
	if len(h.ArchiveSalt) != sealSaltSize {
		return fmt.Errorf("seal header archive_salt must be %d bytes, got %d", sealSaltSize, len(h.ArchiveSalt))
	}
	if len(h.CheckPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("seal header check_public_key must be %d bytes, got %d", ed25519.PublicKeySize, len(h.CheckPublicKey))
	}
	if h.ArchiveParts < 1 || h.ArchiveParts > sealArchiveMaxParts {
		return fmt.Errorf("seal header archive_parts %d outside allowed range 1..%d", h.ArchiveParts, sealArchiveMaxParts)
	}
	return nil
}

// SealArchive compresses plaintext as one zstd stream, splits the compressed
// bytes into parts of at most 64 MiB, generates a fresh archive_salt, seals
// each part with AES-256-GCM bound to the header and part position, and returns
// seal.blob bytes and the sealed parts in order.
func SealArchive(k SealKey, salt []byte, iterations int, plaintext []byte) (header []byte, parts [][]byte, err error) {
	if len(salt) != sealSaltSize {
		return nil, nil, fmt.Errorf("seal salt must be %d bytes, got %d", sealSaltSize, len(salt))
	}
	if iterations < sealMinIterations || iterations > sealMaxIterations {
		return nil, nil, fmt.Errorf("seal iterations %d outside allowed range %d..%d", iterations, sealMinIterations, sealMaxIterations)
	}
	if int64(len(plaintext)) > sealArchiveMaxDecompressed {
		return nil, nil, fmt.Errorf("archive plaintext %d bytes exceeds limit %d", len(plaintext), sealArchiveMaxDecompressed)
	}

	var compBuf bytes.Buffer
	zw, err := zstd.NewWriter(&compBuf,
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("create archive zstd writer: %w", err)
	}
	if _, err := zw.Write(plaintext); err != nil {
		zw.Close()
		return nil, nil, fmt.Errorf("compress archive: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, nil, fmt.Errorf("finish archive compression: %w", err)
	}

	compressed := compBuf.Bytes()
	var rawParts [][]byte
	for len(compressed) > 0 {
		n := min(len(compressed), sealArchivePartSize)
		rawParts = append(rawParts, compressed[:n])
		compressed = compressed[n:]
	}
	if len(rawParts) == 0 {
		rawParts = [][]byte{{}}
	}
	if len(rawParts) > sealArchiveMaxParts {
		return nil, nil, fmt.Errorf("sealed archive requires %d parts, maximum is %d", len(rawParts), sealArchiveMaxParts)
	}

	archiveSalt, err := NewSealSalt()
	if err != nil {
		return nil, nil, err
	}
	checkPub, _ := k.CheckKeyPair()

	hdr := SealHeader{
		Format:         sealFormatV1,
		KDF:            sealKDFPBKDF2SHA256,
		Iterations:     iterations,
		Salt:           append([]byte(nil), salt...),
		ArchiveSalt:    append([]byte(nil), archiveSalt[:]...),
		CheckPublicKey: append([]byte(nil), checkPub...),
		ArchiveParts:   len(rawParts),
	}
	header, err = json.Marshal(hdr)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal seal header: %w", err)
	}
	headerHash := sha256.Sum256(header)

	archKey := k.archiveKey(archiveSalt[:])
	block, err := aes.NewCipher(archKey[:])
	if err != nil {
		return nil, nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("gcm: %w", err)
	}

	parts = make([][]byte, len(rawParts))
	for i, rp := range rawParts {
		nonce := make([]byte, gcm.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, nil, fmt.Errorf("generate archive part nonce: %w", err)
		}
		aad := sealArchiveAAD(i+1, len(rawParts), headerHash)
		parts[i] = gcm.Seal(nonce, nonce, rp, aad)
	}
	return header, parts, nil
}

// OpenArchive parses header, fetches and authenticates parts 1..ArchiveParts
// one at a time via part(i), and decompresses the combined zstd stream with
// bounded decoder memory and a 1 GiB output cap.
func OpenArchive(k SealKey, header []byte, part func(i int) ([]byte, error)) ([]byte, error) {
	if part == nil {
		return nil, errors.New("archive part reader is nil")
	}
	hdr, err := ParseSealHeader(header)
	if err != nil {
		return nil, err
	}
	checkPub, _ := k.CheckKeyPair()
	if subtle.ConstantTimeCompare(hdr.CheckPublicKey, checkPub) != 1 {
		return nil, errors.New("wrong sealing key for this backup")
	}

	archKey := k.archiveKey(hdr.ArchiveSalt)
	block, err := aes.NewCipher(archKey[:])
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}

	pr := &archivePartReader{
		fetch:      part,
		gcm:        gcm,
		headerHash: sha256.Sum256(header),
		nextPart:   1,
		totalParts: hdr.ArchiveParts,
		maxPartLen: sealArchivePartSize + gcm.NonceSize() + gcm.Overhead(),
	}

	zr, err := zstd.NewReader(pr,
		zstd.WithDecoderMaxMemory(sealArchiveDecoderMemory),
		zstd.WithDecoderConcurrency(1),
	)
	if err != nil {
		return nil, fmt.Errorf("create archive zstd reader: %w", err)
	}
	defer zr.Close()

	limited := io.LimitReader(zr, sealArchiveMaxDecompressed+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > sealArchiveMaxDecompressed {
		return nil, fmt.Errorf("decompressed archive exceeds limit %d bytes", sealArchiveMaxDecompressed)
	}
	if pr.nextPart <= pr.totalParts {
		return nil, fmt.Errorf("archive stream ended before part %d of %d", pr.nextPart, pr.totalParts)
	}
	return out, nil
}

type archivePartReader struct {
	fetch      func(i int) ([]byte, error)
	gcm        cipher.AEAD
	headerHash [32]byte
	nextPart   int
	totalParts int
	maxPartLen int
	buf        []byte
}

func (r *archivePartReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.nextPart > r.totalParts {
			return 0, io.EOF
		}
		partNum := r.nextPart
		sealedPart, err := r.fetch(partNum)
		if err != nil {
			return 0, fmt.Errorf("fetch archive part %d of %d: %w", partNum, r.totalParts, err)
		}
		minLen := r.gcm.NonceSize() + r.gcm.Overhead()
		if len(sealedPart) < minLen || len(sealedPart) > r.maxPartLen {
			return 0, fmt.Errorf("archive part %d of %d has invalid size %d", partNum, r.totalParts, len(sealedPart))
		}
		aad := sealArchiveAAD(partNum, r.totalParts, r.headerHash)
		plainPart, err := r.gcm.Open(nil, sealedPart[:r.gcm.NonceSize()], sealedPart[r.gcm.NonceSize():], aad)
		if err != nil {
			return 0, fmt.Errorf("authenticate archive part %d of %d: wrong key or tampered data", partNum, r.totalParts)
		}
		r.nextPart++
		r.buf = plainPart
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func sealArchiveAAD(partNum, partCount int, headerHash [32]byte) []byte {
	return encodeLengthPrefixed(
		[]byte(sealInfoArchive),
		[]byte(strconv.Itoa(partNum)),
		[]byte(strconv.Itoa(partCount)),
		headerHash[:],
	)
}
