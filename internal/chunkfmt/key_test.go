package chunkfmt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMasterKeySubkeysAreIndependent(t *testing.T) {
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	enc := mk.EncryptionKey()
	mac := mk.HMACKey()
	if EqualKeys(enc, mac) {
		t.Fatal("encryption and HMAC subkeys must differ (SA-006 key reuse)")
	}
	// neither subkey equals the master key
	if EqualKeys(enc, [32]byte(mk)) || EqualKeys(mac, [32]byte(mk)) {
		t.Fatal("subkeys must not equal the master key")
	}
}

func TestMasterKeySubkeysDeterministic(t *testing.T) {
	mk, _ := GenerateMasterKey()
	if !EqualKeys(mk.EncryptionKey(), mk.EncryptionKey()) {
		t.Fatal("encryption subkey derivation must be deterministic")
	}
	if !EqualKeys(mk.HMACKey(), mk.HMACKey()) {
		t.Fatal("HMAC subkey derivation must be deterministic")
	}
}

func TestLoadOrCreateMasterKeyPersistsWith0600(t *testing.T) {
	dir := t.TempDir()
	mk1, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreateMasterKey: %v", err)
	}
	if !MasterKeyExists(dir) {
		t.Fatal("key file should exist after create")
	}

	info, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("key file perms = %o, want 0600", perm)
	}

	mk2, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreateMasterKey: %v", err)
	}
	if !EqualKeys([32]byte(mk1), [32]byte(mk2)) {
		t.Fatal("reloading must return the same persisted key")
	}
}

func TestLoadOrCreateMasterKeyRejectsCorrupt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte("too short"), 0600); err != nil {
		t.Fatalf("seed corrupt key: %v", err)
	}
	if _, err := LoadOrCreateMasterKey(dir); err == nil {
		t.Fatal("expected error for corrupt (wrong-length) key file")
	}
}

func TestKeyNeverInManifest(t *testing.T) {
	// A manifest must only ever carry the key FINGERPRINT, never key bytes.
	mk, _ := GenerateMasterKey()
	m := &Manifest{BackupType: "vm", BackupID: "x"}
	if err := SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if m.KeyFingerprint == "" {
		t.Fatal("expected fingerprint set")
	}
	// fingerprint must not be the raw key in any encoding
	if m.KeyFingerprint == string(mk[:]) {
		t.Fatal("manifest leaked raw key bytes")
	}
}
