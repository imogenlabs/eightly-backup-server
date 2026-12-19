package chunkfmt

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	// PathFormatSealed marks a v0.6.0 client-side sealed backup snapshot (EBS-238).
	PathFormatSealed = 3

	// PathFormatSealedStream marks a streaming sealed backup snapshot with no
	// fixed limit on files, pieces, or archive parts (EBS-248).
	PathFormatSealedStream = 4

	// SealHeaderFile is the cleartext JSON header of a sealed snapshot.
	SealHeaderFile = "seal.blob"

	// SealIndexFile lists every sealed piece used by a format-3 sealed snapshot.
	// The backslash is intentional: older agents refuse filenames with \ or /.
	SealIndexFile = `seal\pieces.didx`

	// MaxSealedPiecePlaintext is the largest plaintext piece that may be sealed
	// so incompressible data plus zstd and GCM framing always fits inside 4 MiB.
	MaxSealedPiecePlaintext = 4<<20 - 64<<10

	sealArchivePartPrefix = "seal-archive-"
	sealArchivePartSuffix = ".blob"
	sealIndexPartPrefix   = `seal\pieces-`
	sealIndexPartSuffix   = ".didx"

	sealSaltSize      = 32
	sealMinIterations = 600_000
	sealMaxIterations = 10_000_000

	sealInfoArchive     = "ebs-seal-archive-v1"
	sealInfoCheck       = "ebs-seal-check-v1"
	sealInfoFingerprint = "ebs-seal-fingerprint-v1"
)

// IsSealedPathFormat reports whether pf is a client-side sealed snapshot format
// (v0.6.0 format 3 or streaming format 4).
func IsSealedPathFormat(pf int) bool {
	return pf == PathFormatSealed || pf == PathFormatSealedStream
}

// SealArchivePartName returns the manifest filename for 1-based archive part i.
func SealArchivePartName(i int) string {
	return fmt.Sprintf("%s%04d%s", sealArchivePartPrefix, i, sealArchivePartSuffix)
}

// parseCanonicalPartNumber parses a canonical 1-based part number with at least
// four ASCII digits: 0001..9999 for 4 digits, or 10000+ with no leading zero.
func parseCanonicalPartNumber(mid string) (int, bool) {
	if len(mid) < 4 {
		return 0, false
	}
	if len(mid) > 4 && mid[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(mid); i++ {
		if mid[i] < '0' || mid[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(mid)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

// SealArchivePartIndex parses a sealed archive part filename and returns its
// 1-based positive part number. Anything else returns 0, false.
func SealArchivePartIndex(name string) (int, bool) {
	if !strings.HasPrefix(name, sealArchivePartPrefix) || !strings.HasSuffix(name, sealArchivePartSuffix) {
		return 0, false
	}
	mid := name[len(sealArchivePartPrefix) : len(name)-len(sealArchivePartSuffix)]
	return parseCanonicalPartNumber(mid)
}

// SealIndexPartName returns the manifest filename for 1-based format-4 piece
// index part i (seal\pieces-0001.didx, ..., seal\pieces-10000.didx, ...).
func SealIndexPartName(i int) string {
	return fmt.Sprintf("%s%04d%s", sealIndexPartPrefix, i, sealIndexPartSuffix)
}

// SealIndexPartIndex parses a format-4 sealed piece index part filename and
// returns its 1-based positive part number. Anything else returns 0, false.
func SealIndexPartIndex(name string) (int, bool) {
	if !strings.HasPrefix(name, sealIndexPartPrefix) || !strings.HasSuffix(name, sealIndexPartSuffix) {
		return 0, false
	}
	mid := name[len(sealIndexPartPrefix) : len(name)-len(sealIndexPartSuffix)]
	return parseCanonicalPartNumber(mid)
}

// IsSealedIndexName reports whether name is a valid sealed piece index filename
// (either format-3 seal\pieces.didx or format-4 seal\pieces-NNNN.didx).
func IsSealedIndexName(name string) bool {
	if name == SealIndexFile {
		return true
	}
	_, ok := SealIndexPartIndex(name)
	return ok
}

// IsSealedLayoutName reports whether name belongs to the sealed snapshot layout
// (seal.blob, a sealed piece index, or a valid seal-archive-NNNN.blob part).
func IsSealedLayoutName(name string) bool {
	if name == SealHeaderFile || IsSealedIndexName(name) {
		return true
	}
	_, ok := SealArchivePartIndex(name)
	return ok
}

// SealKey is the 32-byte sealing root key derived from the owner's password
// (or loaded directly from a sealing recovery key).
type SealKey [32]byte

// NewSealSalt generates 32 random bytes for PBKDF2 key derivation.
func NewSealSalt() ([32]byte, error) {
	var salt [32]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return salt, fmt.Errorf("generate seal salt: %w", err)
	}
	return salt, nil
}

// DeriveSealKey derives a 32-byte SealKey with PBKDF2-HMAC-SHA256 using the
// exact password bytes (no normalization). It refuses an empty password, a salt
// other than 32 bytes, or iterations outside 600,000..10,000,000.
func DeriveSealKey(password string, salt []byte, iterations int) (SealKey, error) {
	if iterations < sealMinIterations || iterations > sealMaxIterations {
		return SealKey{}, fmt.Errorf("seal iterations %d outside allowed range %d..%d", iterations, sealMinIterations, sealMaxIterations)
	}
	return deriveSealKeyRaw(password, salt, iterations)
}

func deriveSealKeyRaw(password string, salt []byte, iterations int) (SealKey, error) {
	var k SealKey
	if password == "" {
		return k, errors.New("sealing password must not be empty")
	}
	if len(salt) != sealSaltSize {
		return k, fmt.Errorf("seal salt must be %d bytes, got %d", sealSaltSize, len(salt))
	}
	if iterations < 1 {
		return k, errors.New("seal iterations must be positive")
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(k))
	if err != nil {
		return k, fmt.Errorf("derive seal key: %w", err)
	}
	copy(k[:], dk)
	return k, nil
}

// Fingerprint returns the hex-encoded 32-byte local key fingerprint derived via
// HKDF-SHA256 with info "ebs-seal-fingerprint-v1". Never send this to a server.
func (k SealKey) Fingerprint() string {
	dk := k.hkdfSubkey(nil, sealInfoFingerprint)
	return hex.EncodeToString(dk[:])
}

// CheckKeyPair derives the Ed25519 key pair used to sign and verify sealed
// recovery-check reports (HKDF-SHA256 seed with info "ebs-seal-check-v1").
func (k SealKey) CheckKeyPair() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := k.hkdfSubkey(nil, sealInfoCheck)
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func (k SealKey) archiveKey(archiveSalt []byte) [32]byte {
	return k.hkdfSubkey(archiveSalt, sealInfoArchive)
}

func (k SealKey) hkdfSubkey(salt []byte, info string) [32]byte {
	dk, err := hkdf.Key(sha256.New, k[:], salt, info, 32)
	if err != nil {
		panic(fmt.Sprintf("hkdf derive %q: %v", info, err))
	}
	var out [32]byte
	copy(out[:], dk)
	return out
}

// encodeLengthPrefixed encodes each field as a 4-byte big-endian length
// followed by its raw bytes. Used for archive AAD and sealed check proofs.
func encodeLengthPrefixed(fields ...[]byte) []byte {
	total := 0
	for _, f := range fields {
		total += 4 + len(f)
	}
	out := make([]byte, 0, total)
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}
