package chunkfmt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
)

// SealArchiveStream compresses plaintext read from r as one zstd stream into a
// temporary file inside tempDir, computes the exact part count at
// sealArchivePartSize (64 MiB), creates seal.blob bound to that count, and
// encrypts and emits each part in order via emitPart. Memory stays bounded to
// one part and the zstd encoder working set regardless of total archive size.
// The sealedPart slice passed to emitPart is reused across invocations; callers
// that retain it after emitPart returns must copy it.
func SealArchiveStream(k SealKey, salt []byte, iterations int, r io.Reader, tempDir string, emitPart func(partNum int, sealedPart []byte) error) ([]byte, error) {
	if r == nil {
		return nil, errors.New("archive plaintext reader is nil")
	}
	if emitPart == nil {
		return nil, errors.New("archive part writer is nil")
	}
	if len(salt) != sealSaltSize {
		return nil, fmt.Errorf("seal salt must be %d bytes, got %d", sealSaltSize, len(salt))
	}
	if iterations < sealMinIterations || iterations > sealMaxIterations {
		return nil, fmt.Errorf("seal iterations %d outside allowed range %d..%d", iterations, sealMinIterations, sealMaxIterations)
	}

	tmp, err := os.CreateTemp(tempDir, "ebs-seal-archive-*.zst")
	if err != nil {
		return nil, fmt.Errorf("create temp compressed archive: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	zw, err := zstd.NewWriter(tmp,
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		return nil, fmt.Errorf("create archive zstd writer: %w", err)
	}
	copyBuf := make([]byte, 64<<10)
	if _, err := io.CopyBuffer(zw, r, copyBuf); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("compress archive: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finish archive compression: %w", err)
	}
	compSize, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, fmt.Errorf("measure compressed archive: %w", err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind compressed archive: %w", err)
	}

	partSize := int64(sealArchivePartSize)
	totalParts := 1
	if compSize > 0 {
		parts64 := (compSize + partSize - 1) / partSize
		if parts64 > int64(^uint(0)>>1) {
			return nil, fmt.Errorf("compressed archive requires too many parts (%d)", parts64)
		}
		totalParts = int(parts64)
	}

	archiveSalt, err := NewSealSalt()
	if err != nil {
		return nil, err
	}
	checkPub, _ := k.CheckKeyPair()

	hdr := SealHeader{
		Format:         sealFormatV1,
		KDF:            sealKDFPBKDF2SHA256,
		Iterations:     iterations,
		Salt:           append([]byte(nil), salt...),
		ArchiveSalt:    append([]byte(nil), archiveSalt[:]...),
		CheckPublicKey: append([]byte(nil), checkPub...),
		ArchiveParts:   totalParts,
	}
	header, err := json.Marshal(hdr)
	if err != nil {
		return nil, fmt.Errorf("marshal seal header: %w", err)
	}
	headerHash := sha256.Sum256(header)

	archKey := k.archiveKey(archiveSalt[:])
	block, err := aes.NewCipher(archKey[:])
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}

	bufCap := partSize
	if compSize < bufCap {
		bufCap = compSize
	}
	plainBuf := make([]byte, bufCap)
	sealedBuf := make([]byte, 0, int(bufCap)+gcm.NonceSize()+gcm.Overhead())
	nonce := make([]byte, gcm.NonceSize())

	remaining := compSize
	for partNum := 1; partNum <= totalParts; partNum++ {
		n := remaining
		if n > partSize {
			n = partSize
		}
		var chunk []byte
		if n > 0 {
			chunk = plainBuf[:n]
			if _, err := io.ReadFull(tmp, chunk); err != nil {
				return nil, fmt.Errorf("read compressed archive part %d of %d: %w", partNum, totalParts, err)
			}
		}
		remaining -= n
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, fmt.Errorf("generate archive part nonce: %w", err)
		}
		aad := sealArchiveAAD(partNum, totalParts, headerHash)
		sealedBuf = append(sealedBuf[:0], nonce...)
		sealedBuf = gcm.Seal(sealedBuf, nonce, chunk, aad)
		if err := emitPart(partNum, sealedBuf); err != nil {
			return nil, err
		}
	}
	return header, nil
}

// OpenArchiveStream parses header, authenticates archive parts 1..ArchiveParts
// on demand via part(i) (each bounded at 64 MiB + GCM framing), and returns a
// streaming zstd reader over the combined plaintext. It imposes no total
// decompressed byte cap; callers bound each record they read.
func OpenArchiveStream(k SealKey, header []byte, part func(i int) ([]byte, error)) (io.ReadCloser, error) {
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
	return &archiveStreamReader{pr: pr, zr: zr}, nil
}

type archiveStreamReader struct {
	pr      *archivePartReader
	zr      *zstd.Decoder
	closed  bool
	checked bool
}

func (r *archiveStreamReader) Read(p []byte) (int, error) {
	n, err := r.zr.Read(p)
	if err == io.EOF && !r.checked {
		r.checked = true
		if r.pr.nextPart <= r.pr.totalParts {
			return n, fmt.Errorf("archive stream ended before part %d of %d", r.pr.nextPart, r.pr.totalParts)
		}
	}
	return n, err
}

func (r *archiveStreamReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	r.zr.Close()
	return nil
}
