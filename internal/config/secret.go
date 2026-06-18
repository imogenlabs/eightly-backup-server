package config

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// configKeyFile is the host-bound key that protects secrets stored in the
// config JSON files (SA-013). It holds 32 raw crypto/rand bytes, lives next to
// the config files, and is written 0600. Losing it makes stored S3 secret keys
// and remote tokens unrecoverable (the operator must re-enter them) — which is
// the point: a copy of the JSON without the key file is useless.
const configKeyFile = ".ebs-config-key"

// secretPrefix tags an encrypted field value so load() can tell ciphertext from
// a legacy cleartext value written before this change. The version segment
// allows the format to evolve.
const secretPrefix = "enc:v1:"

// keyCache memoises the per-directory config key so we don't re-read it on every
// save/load. Keyed by the absolute directory holding the config files.
var (
	keyCacheMu sync.Mutex
	keyCache   = map[string][32]byte{}
)

// configKey returns the host-bound config key for the directory that holds the
// given config file, creating it (0600) on first use.
func configKey(configFilePath string) ([32]byte, error) {
	dir := filepath.Dir(configFilePath)
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}

	keyCacheMu.Lock()
	defer keyCacheMu.Unlock()
	if k, ok := keyCache[abs]; ok {
		return k, nil
	}

	k, err := loadOrCreateConfigKey(abs)
	if err != nil {
		return [32]byte{}, err
	}
	keyCache[abs] = k
	return k, nil
}

func loadOrCreateConfigKey(dir string) ([32]byte, error) {
	p := filepath.Join(dir, configKeyFile)
	var key [32]byte

	data, err := os.ReadFile(p)
	if err == nil {
		if len(data) != len(key) {
			return key, fmt.Errorf("corrupt config key %s: expected %d bytes, got %d", p, len(key), len(data))
		}
		copy(key[:], data)
		return key, nil
	}
	if !os.IsNotExist(err) {
		return key, fmt.Errorf("read config key: %w", err)
	}

	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return key, fmt.Errorf("generate config key: %w", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return key, fmt.Errorf("create config dir: %w", err)
	}
	if err := writeConfigKey(p, key[:]); err != nil {
		return key, err
	}
	return key, nil
}

func writeConfigKey(path string, key []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, key, 0600); err != nil {
		return fmt.Errorf("write config key: %w", err)
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("chmod config key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("install config key: %w", err)
	}
	return nil
}

// encryptSecret seals a plaintext secret with the config key and returns a
// tagged, base64-encoded ciphertext. An empty input stays empty so absent
// secrets are never turned into stored ciphertext.
func encryptSecret(key [32]byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	sealed, err := chunkfmt.EncryptChunk(key, []byte(plaintext))
	if err != nil {
		return "", fmt.Errorf("encrypt secret: %w", err)
	}
	return secretPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// decryptSecret reverses encryptSecret. A value without the secretPrefix is a
// legacy cleartext secret (written before SA-013) and is returned as-is; it gets
// re-encrypted the next time the store is saved.
func decryptSecret(key [32]byte, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, secretPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretPrefix))
	if err != nil {
		return "", fmt.Errorf("decode secret: %w", err)
	}
	plain, err := chunkfmt.DecryptChunk(key, raw)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}

// secretSealer is implemented by config items that carry secret fields needing
// encryption at rest. seal returns a copy with secrets encrypted (for writing);
// unseal returns a copy with secrets decrypted (after reading). Both leave the
// receiver untouched so the in-memory items stay plaintext. They return `any`
// (concretely the same type) so the generic Store can apply them without
// knowing T; Store.sealItems/unsealItems assert back to T.
type secretSealer interface {
	seal(key [32]byte) (any, error)
	unseal(key [32]byte) (any, error)
}

func (t S3Target) seal(key [32]byte) (any, error) {
	enc, err := encryptSecret(key, t.SecretKey)
	if err != nil {
		return nil, err
	}
	t.SecretKey = enc
	return t, nil
}

func (t S3Target) unseal(key [32]byte) (any, error) {
	dec, err := decryptSecret(key, t.SecretKey)
	if err != nil {
		return nil, err
	}
	t.SecretKey = dec
	return t, nil
}

func (r Remote) seal(key [32]byte) (any, error) {
	enc, err := encryptSecret(key, r.Token)
	if err != nil {
		return nil, err
	}
	r.Token = enc
	return r, nil
}

func (r Remote) unseal(key [32]byte) (any, error) {
	dec, err := decryptSecret(key, r.Token)
	if err != nil {
		return nil, err
	}
	r.Token = dec
	return r, nil
}

// hasSealedSecrets reports whether T carries encryptable secret fields. Used to
// skip key creation for stores that have none (traffic rules, permissions...).
func hasSealedSecrets[T named]() bool {
	var zero T
	_, ok := any(zero).(secretSealer)
	return ok
}

// sealItems returns a copy of items with secrets encrypted, for persistence.
// Items that don't implement secretSealer pass through unchanged.
func sealItems[T named](key [32]byte, items []T) ([]T, error) {
	out := make([]T, len(items))
	copy(out, items)
	for i := range out {
		s, ok := any(out[i]).(secretSealer)
		if !ok {
			return items, nil // T has no secrets; persist as-is
		}
		sealed, err := s.seal(key)
		if err != nil {
			return nil, err
		}
		out[i] = sealed.(T)
	}
	return out, nil
}

// unsealItems decrypts secrets in place after load. Items without secrets pass
// through unchanged.
func unsealItems[T named](key [32]byte, items []T) error {
	for i := range items {
		s, ok := any(items[i]).(secretSealer)
		if !ok {
			return nil
		}
		unsealed, err := s.unseal(key)
		if err != nil {
			return err
		}
		items[i] = unsealed.(T)
	}
	return nil
}
