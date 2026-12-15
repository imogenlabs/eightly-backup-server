package chunkfmt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/klauspost/compress/zstd"
)

const (
	pieceNonceLabel = "ebs-agent-seal-zstd-v1"
	pieceSealAAD    = "ebs-agent-seal-zstd"

	minSealedPieceBytes = 12 + 16 // 12-byte GCM nonce + 16-byte GCM tag
	maxSealedPieceBytes = 4 << 20 // 4 MiB hard cap on sealed piece size
)

var (
	sealPieceEncoder *zstd.Encoder
	sealPieceDecoder *zstd.Decoder
)

func init() {
	var err error
	// Fixed encoder options: single level, no concurrency, no dictionary, so
	// identical plaintext under the same key always yields the same piece id.
	sealPieceEncoder, err = zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		panic(fmt.Sprintf("create seal piece zstd encoder: %v", err))
	}
	sealPieceDecoder, err = zstd.NewReader(nil,
		zstd.WithDecoderMaxMemory(MaxSealedPiecePlaintext),
		zstd.WithDecoderConcurrency(1),
	)
	if err != nil {
		panic(fmt.Sprintf("create seal piece zstd decoder: %v", err))
	}
}

// SealPiece compresses plaintext with fixed zstd options and seals it with
// AES-256-GCM using a deterministic nonce derived from k and SHA-256(compressed).
// It refuses inputs larger than MaxSealedPiecePlaintext.
func SealPiece(k SealKey, plaintext []byte) (id string, sealed []byte, err error) {
	if len(plaintext) > MaxSealedPiecePlaintext {
		return "", nil, fmt.Errorf("piece plaintext %d bytes exceeds limit %d", len(plaintext), MaxSealedPiecePlaintext)
	}
	return sealPieceRaw(k, plaintext)
}

func sealPieceRaw(k SealKey, plaintext []byte) (string, []byte, error) {
	compressed := sealPieceEncoder.EncodeAll(plaintext, nil)
	nonce := derivePieceNonce(k, compressed)

	block, err := aes.NewCipher(k[:])
	if err != nil {
		return "", nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, fmt.Errorf("gcm: %w", err)
	}

	out := make([]byte, len(nonce), len(nonce)+len(compressed)+gcm.Overhead())
	copy(out, nonce)
	sealed := gcm.Seal(out, nonce, compressed, []byte(pieceSealAAD))
	if len(sealed) > maxSealedPieceBytes {
		return "", nil, fmt.Errorf("sealed piece %d bytes exceeds limit %d", len(sealed), maxSealedPieceBytes)
	}

	sum := sha256.Sum256(sealed)
	return hex.EncodeToString(sum[:]), sealed, nil
}

// sealPieceUncheckedForTest skips the plaintext size check so tests can build a
// valid sealed decompression bomb that inflates past MaxSealedPiecePlaintext.
func sealPieceUncheckedForTest(k SealKey, plaintext []byte) (string, []byte, error) {
	return sealPieceRaw(k, plaintext)
}

// OpenPiece verifies the piece length, SHA-256 id, and AES-256-GCM tag, then
// decompresses the piece with a hard cap of MaxSealedPiecePlaintext.
func OpenPiece(k SealKey, id string, sealed []byte) ([]byte, error) {
	if len(sealed) < minSealedPieceBytes || len(sealed) > maxSealedPieceBytes {
		return nil, fmt.Errorf("sealed piece size %d outside allowed range %d..%d", len(sealed), minSealedPieceBytes, maxSealedPieceBytes)
	}
	sum := sha256.Sum256(sealed)
	if hex.EncodeToString(sum[:]) != id {
		return nil, errors.New("sealed piece digest does not match its id")
	}

	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}

	nonce := sealed[:gcm.NonceSize()]
	ciphertext := sealed[gcm.NonceSize():]
	compressed, err := gcm.Open(nil, nonce, ciphertext, []byte(pieceSealAAD))
	if err != nil {
		return nil, errors.New("sealed piece authentication failed")
	}

	plain, err := sealPieceDecoder.DecodeAll(compressed, nil)
	if err != nil {
		return nil, fmt.Errorf("decompress sealed piece: %w", err)
	}
	if len(plain) > MaxSealedPiecePlaintext {
		return nil, fmt.Errorf("decompressed sealed piece %d bytes exceeds limit %d", len(plain), MaxSealedPiecePlaintext)
	}
	if plain == nil {
		plain = []byte{}
	}
	return plain, nil
}

func derivePieceNonce(k SealKey, compressed []byte) []byte {
	sub := hmac.New(sha256.New, k[:])
	sub.Write([]byte(pieceNonceLabel))
	nonceKey := sub.Sum(nil)

	cHash := sha256.Sum256(compressed)
	mac := hmac.New(sha256.New, nonceKey)
	mac.Write(cHash[:])
	return mac.Sum(nil)[:12]
}
