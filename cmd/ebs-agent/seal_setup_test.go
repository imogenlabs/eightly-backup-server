package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealSetupCLI_InteractivePromptAndReplace(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "seal.json")
	rk1 := filepath.Join(dir, "rk1.txt")
	rk2 := filepath.Join(dir, "rk2.txt")

	t.Setenv("EBS_SEAL_PASSWORD", "")
	_ = os.Unsetenv("EBS_SEAL_PASSWORD")

	// Missing -recovery-key-out -> exit 2.
	var out, errout bytes.Buffer
	if code := runWithInput([]string{"seal-setup", "-seal-config", cfgFile}, strings.NewReader(""), &out, &errout); code != 2 {
		t.Fatalf("missing -recovery-key-out: code=%d stderr=%q", code, errout.String())
	}

	// Mismatched interactive passwords -> exit 2, nothing saved.
	out.Reset()
	errout.Reset()
	code := runWithInput(
		[]string{"seal-setup", "-seal-config", cfgFile, "-recovery-key-out", rk1},
		strings.NewReader("first-secret-password\nsecond-secret-password\n"),
		&out, &errout,
	)
	if code != 2 || !strings.Contains(errout.String(), "match") {
		t.Fatalf("password mismatch: code=%d stderr=%q", code, errout.String())
	}
	if _, err := os.Stat(cfgFile); !os.IsNotExist(err) {
		t.Fatalf("mismatch saved settings: %v", err)
	}
	if _, err := os.Stat(rk1); !os.IsNotExist(err) {
		t.Fatalf("mismatch created recovery key: %v", err)
	}

	// Matching interactive passwords -> exit 0, prints recovery key path and warning, never prints password.
	out.Reset()
	errout.Reset()
	const pw = "interactive-strong-pass-1"
	code = runWithInput(
		[]string{"seal-setup", "-seal-config", cfgFile, "-recovery-key-out", rk1},
		strings.NewReader(pw+"\n"+pw+"\n"),
		&out, &errout,
	)
	if code != 0 {
		t.Fatalf("seal-setup failed: code=%d stdout=%q stderr=%q", code, out.String(), errout.String())
	}
	if !strings.Contains(out.String(), rk1) {
		t.Errorf("stdout should mention recovery key path %q: %q", rk1, out.String())
	}
	if !strings.Contains(strings.ToLower(out.String()), "losing both") {
		t.Errorf("stdout should warn about losing both password and recovery key: %q", out.String())
	}
	if strings.Contains(out.String(), pw) || strings.Contains(errout.String(), pw) {
		t.Fatal("password leaked to output")
	}

	// Repeat without -replace -> exit 2.
	out.Reset()
	errout.Reset()
	code = runWithInput(
		[]string{"seal-setup", "-seal-config", cfgFile, "-recovery-key-out", rk2},
		strings.NewReader(pw+"\n"+pw+"\n"),
		&out, &errout,
	)
	if code != 2 || !strings.Contains(errout.String(), "older sealed backups") {
		t.Fatalf("repeat without -replace: code=%d stderr=%q", code, errout.String())
	}

	// Repeat with -replace -> exit 0.
	out.Reset()
	errout.Reset()
	const pw2 = "replacement-strong-pass-2"
	code = runWithInput(
		[]string{"seal-setup", "-seal-config", cfgFile, "-recovery-key-out", rk2, "-replace"},
		strings.NewReader(pw2+"\n"+pw2+"\n"),
		&out, &errout,
	)
	if code != 0 {
		t.Fatalf("seal-setup -replace failed: code=%d stderr=%q", code, errout.String())
	}
}

func TestBackupSealCLI_PreflightReturnsExit2(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "missing-seal.json")
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("some-strong-password-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errout bytes.Buffer
	code := run([]string{
		"backup", "-server", "127.0.0.1", "-port", "1", "-datastore", "main",
		"-seal", "-seal-config", cfgFile, "-seal-password-file", pwFile, src,
	}, &out, &errout)
	if code != 2 {
		t.Fatalf("backup -seal before setup: want exit 2, got %d (stderr=%q)", code, errout.String())
	}
}

func TestSealSetupCLI_SamePathAndExistingRecoveryKeyExit2(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EBS_SEAL_PASSWORD", "")
	_ = os.Unsetenv("EBS_SEAL_PASSWORD")

	// Same path for -seal-config and -recovery-key-out with -replace -> exit 2, no prompt.
	same := filepath.Join(dir, "seal.json")
	var out, errout bytes.Buffer
	code := runWithInput(
		[]string{"seal-setup", "-seal-config", same, "-recovery-key-out", same, "-replace"},
		strings.NewReader(""),
		&out, &errout,
	)
	if code != 2 {
		t.Fatalf("same path: want exit 2, got %d (stderr=%q)", code, errout.String())
	}
	if strings.Contains(errout.String(), "Enter sealing password") {
		t.Fatalf("same path prompted for password: %q", errout.String())
	}

	// Existing -recovery-key-out -> exit 2, no prompt.
	existing := filepath.Join(dir, "existing-rk.txt")
	if err := os.WriteFile(existing, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errout.Reset()
	code = runWithInput(
		[]string{"seal-setup", "-seal-config", filepath.Join(dir, "other.json"), "-recovery-key-out", existing},
		strings.NewReader(""),
		&out, &errout,
	)
	if code != 2 {
		t.Fatalf("existing recovery key: want exit 2, got %d (stderr=%q)", code, errout.String())
	}
	if strings.Contains(errout.String(), "Enter sealing password") {
		t.Fatalf("existing recovery key prompted for password: %q", errout.String())
	}
}
