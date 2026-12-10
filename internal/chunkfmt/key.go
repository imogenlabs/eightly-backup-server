package chunkfmt

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
)

// KeyFile is the on-disk name of a datastore's master encryption key, stored
// inside the datastore directory with 0600 permissions. The file holds 32 raw
// bytes of crypto/rand entropy — the master key — and NEVER appears in a
// manifest or any API response in cleartext.
const KeyFile = ".ebs-key"

// Key lifecycle (SA-004 / SA-021):
//
//   - Each datastore owns one master key, generated with crypto/rand on first
//     use and persisted to {datastore}/.ebs-key (0600, root-owned in prod).
//   - The master key is NEVER used directly. Two purpose-bound subkeys are
//     derived from it with HKDF-SHA256 using distinct info labels, so the chunk
//     cipher key and the manifest MAC key are cryptographically independent
//     (fixes the SA-006 key-reuse finding).
//   - Chunks are encrypted at rest with the encryption subkey (AES-256-GCM,
//     fresh nonce per write). Manifests are signed with the MAC subkey.
//   - Rotating a key means re-encrypting the datastore; the KeyFingerprint on a
//     manifest lets a restore detect a key mismatch up front.
//
// The master key is the single secret protecting a datastore's data at rest;
// guarding {datastore}/.ebs-key (perms + host access) is the operator's job and
// is documented in SECURITY.md.

const (
	infoChunkEncryption = "ebs/chunk-encryption/v1"
	infoManifestHMAC    = "ebs/manifest-hmac/v1"
)

// MasterKey is a datastore's root key material. Subkeys are derived from it.
type MasterKey [32]byte

// EncryptionKey derives the AES-256-GCM chunk-encryption subkey.
func (mk MasterKey) EncryptionKey() [32]byte {
	return mk.derive(infoChunkEncryption)
}

// HMACKey derives the manifest-signing subkey. It is independent of the
// encryption key (distinct HKDF info), so a single primitive's key never doubles
// as another's.
func (mk MasterKey) HMACKey() [32]byte {
	return mk.derive(infoManifestHMAC)
}

func (mk MasterKey) derive(info string) [32]byte {
	dk, err := hkdf.Key(sha256.New, mk[:], nil, info, 32)
	if err != nil {
		// hkdf.Key only errors on absurd output lengths; 32 bytes is always fine.
		panic(fmt.Sprintf("hkdf derive %q: %v", info, err))
	}
	var out [32]byte
	copy(out[:], dk)
	return out
}

// GenerateMasterKey returns 32 fresh random bytes of key material.
func GenerateMasterKey() (MasterKey, error) {
	var mk MasterKey
	if _, err := io.ReadFull(rand.Reader, mk[:]); err != nil {
		return mk, fmt.Errorf("generate master key: %w", err)
	}
	return mk, nil
}

// LoadOrCreateMasterKey reads the datastore's master key, generating and
// persisting one (0600) on first use. The write is atomic (temp file + rename)
// so a crash can never leave a half-written key.
func LoadOrCreateMasterKey(datastorePath string) (MasterKey, error) {
	p := filepath.Join(datastorePath, KeyFile)
	data, err := os.ReadFile(p)
	if err == nil {
		var mk MasterKey
		if len(data) != len(mk) {
			return mk, fmt.Errorf("corrupt master key %s: expected %d bytes, got %d", p, len(mk), len(data))
		}
		copy(mk[:], data)
		return mk, nil
	}
	if !os.IsNotExist(err) {
		return MasterKey{}, fmt.Errorf("read master key: %w", err)
	}

	mk, err := GenerateMasterKey()
	if err != nil {
		return MasterKey{}, err
	}
	if err := writeKeyFile(p, mk[:]); err != nil {
		if errors.Is(err, errKeyExists) {
			// Another caller made the key first: use that one, never a second.
			return LoadMasterKey(datastorePath)
		}
		return MasterKey{}, err
	}
	return mk, nil
}

// errKeyExists means a key was already on disk; writeKeyFile never replaces
// one, because chunks may already be sealed with it.
var errKeyExists = errors.New("the datastore already has a key")

// keyMu serializes every key creation and install in this process, the only
// one that creates datastore keys, so "create it only if it is not there"
// holds whatever the file system offers.
var keyMu sync.Mutex

// linkKeyFile is os.Link; tests replace it to act as a file system without hard
// links.
var linkKeyFile = os.Link

// WithoutKey runs fn while no key can be created, if the datastore has none,
// and reports whether it ran. A verify that writes unsealed repairs uses it,
// so a key cannot appear halfway through a repair.
func WithoutKey(datastorePath string, fn func()) bool {
	keyMu.Lock()
	defer keyMu.Unlock()
	if MasterKeyExists(datastorePath) {
		return false
	}
	fn()
	return true
}

// writeKeyFile installs a key only if none is there. It is written whole to a
// temporary file first, so the key's name never shows a partial key; it is
// then added with a hard link, which fails if a key is already there, or, on
// a file system without hard links, renamed into place after checking that
// none is there (safe under keyMu).
func writeKeyFile(path string, key []byte) error {
	keyMu.Lock()
	defer keyMu.Unlock()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := path + ".tmp." + hex.EncodeToString(b[:])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("write master key: %w", err)
	}
	defer os.Remove(tmp)
	// Owner-only before the key is written into it: mode 0600 is all Windows
	// would otherwise get, and there it means nothing.
	if err := ownerfile.Restrict(f); err != nil {
		f.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write master key: %w", err)
	}
	err = linkKeyFile(tmp, path)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return errKeyExists
	}
	if _, serr := os.Lstat(path); serr == nil {
		return errKeyExists
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("install master key: %w", err)
	}
	return nil
}

// MasterKeyExists reports whether a datastore already has a master key on disk.
func MasterKeyExists(datastorePath string) bool {
	_, err := os.Stat(filepath.Join(datastorePath, KeyFile))
	return err == nil
}

// EqualKeys is a constant-time comparison of two 32-byte keys (test/helper use).
func EqualKeys(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
