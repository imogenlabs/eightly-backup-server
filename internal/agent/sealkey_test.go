package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestLoadSealPasswordSources(t *testing.T) {
	// Neither file nor env -> clear error.
	t.Setenv("EBS_SEAL_PASSWORD", "")
	if err := os.Unsetenv("EBS_SEAL_PASSWORD"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSealPassword(Config{}); err == nil {
		t.Fatal("expected error when no password source is set")
	}

	// Env variable works and preserves exact bytes (including leading/trailing spaces).
	t.Setenv("EBS_SEAL_PASSWORD", "  exact-env-pass  ")
	got, err := loadSealPassword(Config{})
	if err != nil {
		t.Fatalf("loadSealPassword(env): %v", err)
	}
	if got != "  exact-env-pass  " {
		t.Fatalf("got %q, want %q", got, "  exact-env-pass  ")
	}

	// Empty env variable is refused.
	t.Setenv("EBS_SEAL_PASSWORD", "")
	if _, err := loadSealPassword(Config{}); err == nil {
		t.Fatal("expected error for empty EBS_SEAL_PASSWORD")
	}

	// Password file takes precedence over env, reads first line, trims only trailing CR/LF.
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("  file-pass-with-spaces  \r\nsecond-line\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EBS_SEAL_PASSWORD", "env-pass-should-lose")
	got, err = loadSealPassword(Config{SealPasswordFile: pwFile})
	if err != nil {
		t.Fatalf("loadSealPassword(file CRLF): %v", err)
	}
	if got != "  file-pass-with-spaces  " {
		t.Fatalf("got %q, want %q", got, "  file-pass-with-spaces  ")
	}

	// LF-only file.
	pwLF := filepath.Join(dir, "pw-lf.txt")
	if err := os.WriteFile(pwLF, []byte("lf-only-pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = loadSealPassword(Config{SealPasswordFile: pwLF})
	if err != nil || got != "lf-only-pass" {
		t.Fatalf("LF file: got (%q, %v)", got, err)
	}

	// Empty password file (or only CRLF) is refused.
	for _, tc := range []struct {
		name, body string
	}{
		{"empty", ""},
		{"lf", "\n"},
		{"crlf", "\r\n"},
	} {
		p := filepath.Join(dir, tc.name+".txt")
		if err := os.WriteFile(p, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSealPassword(Config{SealPasswordFile: p}); err == nil {
			t.Errorf("expected error for %s password file", tc.name)
		}
	}

	// Missing password file is refused (never falls back to env).
	if _, err := loadSealPassword(Config{SealPasswordFile: filepath.Join(dir, "does-not-exist")}); err == nil {
		t.Fatal("expected error for missing password file")
	}
}

func TestHasSealKeySource(t *testing.T) {
	t.Setenv("EBS_SEAL_PASSWORD", "")
	if hasSealKeySource(Config{}) {
		t.Error("hasSealKeySource(empty) = true, want false")
	}
	if !hasSealKeySource(Config{SealPasswordFile: "/tmp/pw"}) {
		t.Error("hasSealKeySource(SealPasswordFile) = false, want true")
	}
	if !hasSealKeySource(Config{SealRecoveryKeyFile: "/tmp/rk"}) {
		t.Error("hasSealKeySource(SealRecoveryKeyFile) = false, want true")
	}
	t.Setenv("EBS_SEAL_PASSWORD", "some-secret-password")
	if !hasSealKeySource(Config{}) {
		t.Error("hasSealKeySource(env) = false, want true")
	}
}

func TestSealKeyForPrecedenceAndErrors(t *testing.T) {
	salt, err := chunkfmt.NewSealSalt()
	if err != nil {
		t.Fatal(err)
	}
	hdr := chunkfmt.SealHeader{
		Format:     "ebs-sealed-v1",
		KDF:        "pbkdf2-sha256",
		Iterations: 600_000,
		Salt:       salt[:],
	}

	const pw = "test-sealing-password-123"
	pwKey, err := chunkfmt.DeriveSealKey(pw, salt[:], 600_000)
	if err != nil {
		t.Fatal(err)
	}
	var rkKey chunkfmt.SealKey
	for i := range rkKey {
		rkKey[i] = byte(0x50 + i)
	}

	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte(pw+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rkFile := filepath.Join(dir, "rk.txt")
	if err := os.WriteFile(rkFile, []byte(chunkfmt.FormatSealRecoveryKey(rkKey)), 0600); err != nil {
		t.Fatal(err)
	}

	// Recovery key file wins over both password file and env var.
	t.Setenv("EBS_SEAL_PASSWORD", pw)
	k, used, err := sealKeyFor(Config{
		SealRecoveryKeyFile: rkFile,
		SealPasswordFile:    pwFile,
	}, hdr)
	if err != nil {
		t.Fatalf("sealKeyFor(recovery wins): %v", err)
	}
	if used != "recovery_key" || k != rkKey {
		t.Fatalf("got used=%q key=%x, want recovery_key / %x", used, k, rkKey)
	}

	// Password file derives key with header salt and iterations.
	k, used, err = sealKeyFor(Config{SealPasswordFile: pwFile}, hdr)
	if err != nil {
		t.Fatalf("sealKeyFor(password file): %v", err)
	}
	if used != "password" || k != pwKey {
		t.Fatalf("got used=%q key mismatch", used)
	}

	// Env password derives key when no files given.
	k, used, err = sealKeyFor(Config{}, hdr)
	if err != nil {
		t.Fatalf("sealKeyFor(env): %v", err)
	}
	if used != "password" || k != pwKey {
		t.Fatalf("got used=%q key mismatch", used)
	}

	// Missing recovery key file fails and does NOT fall back to password.
	if _, _, err := sealKeyFor(Config{
		SealRecoveryKeyFile: filepath.Join(dir, "missing.rk"),
		SealPasswordFile:    pwFile,
	}, hdr); err == nil {
		t.Error("expected error for missing recovery key file")
	}

	// No key source at all -> clear error.
	t.Setenv("EBS_SEAL_PASSWORD", "")
	if err := os.Unsetenv("EBS_SEAL_PASSWORD"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sealKeyFor(Config{}, hdr); err == nil {
		t.Error("expected error when no key source is configured")
	}
}

func TestSealSettingsPath(t *testing.T) {
	// Explicit SealConfigFile wins.
	got, err := sealSettingsPath(Config{SealConfigFile: "/custom/seal.json"})
	if err != nil || got != "/custom/seal.json" {
		t.Fatalf("explicit config path: got (%q, %v)", got, err)
	}

	// Respects EBS_AGENT_CONFIG_DIR like pins.go.
	cfgDir := t.TempDir()
	t.Setenv("EBS_AGENT_CONFIG_DIR", cfgDir)
	got, err = sealSettingsPath(Config{})
	if err != nil {
		t.Fatalf("sealSettingsPath(EBS_AGENT_CONFIG_DIR): %v", err)
	}
	want := filepath.Join(cfgDir, "seal.json")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Default falls back to os.UserConfigDir()/ebs-agent/seal.json.
	t.Setenv("EBS_AGENT_CONFIG_DIR", "")
	got, err = sealSettingsPath(Config{})
	if err != nil {
		t.Fatalf("sealSettingsPath(default): %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(got), "/ebs-agent/seal.json") {
		t.Fatalf("unexpected default settings path: %q", got)
	}
}
