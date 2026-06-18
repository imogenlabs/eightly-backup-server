package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newS3Store(t *testing.T, dir string) *Store[S3Target] {
	t.Helper()
	s := &Store[S3Target]{filePath: filepath.Join(dir, "s3-targets.json")}
	if err := s.load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	return s
}

func newRemoteStore(t *testing.T, dir string) *Store[Remote] {
	t.Helper()
	s := &Store[Remote]{filePath: filepath.Join(dir, "remotes.json")}
	if err := s.load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	return s
}

// TestS3SecretEncryptedAtRest proves SA-013 for S3 targets: the cleartext secret
// never appears in the on-disk JSON, but Get round-trips the plaintext.
func TestS3SecretEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	const secret = "super-secret-aws-key-AKIA1234567890"

	s := newS3Store(t, dir)
	if _, err := s.Create(S3Target{
		Name:         "offsite",
		Endpoint:     "127.0.0.1:9000",
		Bucket:       "backups",
		AccessKeyID:  "AKIAEXAMPLE",
		SecretKey:    secret,
		UseSSL:       true,
		AllowPrivate: true,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "s3-targets.json"))
	if err != nil {
		t.Fatalf("read json: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("plaintext secret found in on-disk JSON:\n%s", raw)
	}

	// A fresh store reading the same files must decrypt back to plaintext.
	s2 := newS3Store(t, dir)
	got := s2.Get("offsite")
	if got == nil {
		t.Fatal("target not found after reload")
	}
	if got.SecretKey != secret {
		t.Fatalf("secret did not round-trip: got %q want %q", got.SecretKey, secret)
	}

	// Sanity: the persisted value is valid JSON and the secret field is non-empty
	// (i.e. it was stored, just encrypted — not silently dropped).
	var onDisk []S3Target
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("on-disk json invalid: %v", err)
	}
	if len(onDisk) != 1 || onDisk[0].SecretKey == "" {
		t.Fatal("expected one target with a (ciphertext) secret_key on disk")
	}
	if onDisk[0].SecretKey == secret {
		t.Fatal("on-disk secret_key is plaintext")
	}
}

// TestRemoteTokenEncryptedAtRest proves SA-013 for remote tokens.
func TestRemoteTokenEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	const token = "bearer-token-deadbeefcafe"

	s := newRemoteStore(t, dir)
	if _, err := s.Create(Remote{
		Name:         "peer",
		Host:         "192.168.1.50",
		Port:         8007,
		AuthID:       "sync@ebs",
		Token:        token,
		AllowPrivate: true,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "remotes.json"))
	if err != nil {
		t.Fatalf("read json: %v", err)
	}
	if strings.Contains(string(raw), token) {
		t.Fatalf("plaintext token found in on-disk JSON:\n%s", raw)
	}

	s2 := newRemoteStore(t, dir)
	got := s2.Get("peer")
	if got == nil {
		t.Fatal("remote not found after reload")
	}
	if got.Token != token {
		t.Fatalf("token did not round-trip: got %q want %q", got.Token, token)
	}
}

// TestConfigKeyFileMode proves the host-bound config key is written 0600.
func TestConfigKeyFileMode(t *testing.T) {
	dir := t.TempDir()
	s := newS3Store(t, dir)
	if _, err := s.Create(S3Target{Name: "x", Endpoint: "127.0.0.1:9000", Bucket: "b", SecretKey: "s", AllowPrivate: true}); err != nil {
		t.Fatalf("create: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, configKeyFile))
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("config key file perms = %o, want 0600", perm)
	}
}

// TestEmptySecretStaysEmpty proves an absent secret is not encrypted into a
// non-empty ciphertext (so HasSecret/HasToken stay accurate and omitempty works).
func TestEmptySecretStaysEmpty(t *testing.T) {
	dir := t.TempDir()
	s := newS3Store(t, dir)
	if _, err := s.Create(S3Target{Name: "nosec", Endpoint: "127.0.0.1:9000", Bucket: "b", AllowPrivate: true}); err != nil {
		t.Fatalf("create: %v", err)
	}
	s2 := newS3Store(t, dir)
	got := s2.Get("nosec")
	if got == nil || got.SecretKey != "" {
		t.Fatalf("expected empty secret to stay empty, got %+v", got)
	}
}
