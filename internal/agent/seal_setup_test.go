package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
)

func setupSealForTest(t *testing.T, password string) (cfgFile, pwFile, rkFile string) {
	t.Helper()
	dir := t.TempDir()
	cfgFile = filepath.Join(dir, "seal.json")
	pwFile = filepath.Join(dir, "pw.txt")
	rkFile = filepath.Join(dir, "recovery-key.txt")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := SealSetup(Config{
		SealPasswordFile: pwFile,
		SealConfigFile:   cfgFile,
	}, SealSetupOptions{
		RecoveryKeyOut: rkFile,
	})
	if err != nil {
		t.Fatalf("SealSetup: %v", err)
	}
	if res.SettingsPath != cfgFile || res.RecoveryKeyOut != rkFile {
		t.Fatalf("unexpected setup result: %+v", res)
	}
	return cfgFile, pwFile, rkFile
}

// AC3: backup -seal before setup refuses and sends nothing; setup with existing
// or unwritable recovery key path fails and saves no settings; short password is
// refused; wrong password at backup refuses and sends nothing; after setup the
// backup runs.
func TestBackupSealed_AC3_SetupAndPreflightRefusals(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "seal.json")
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("correct-sealing-password-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("hello sealed world"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile
	cfg.Paths = []string{srcDir}

	// 1. Backup -seal before setup refuses (ErrUsage -> exit 2) and sends nothing.
	_, err := Backup(cfg, nil)
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("before setup: want ErrUsage, got %v", err)
	}
	if srv.requestCount() != 0 {
		t.Fatalf("before setup sent %d requests, want 0", srv.requestCount())
	}

	// 2. Setup with short password (<12 chars) is refused and saves no settings.
	shortPW := filepath.Join(dir, "short.txt")
	if err := os.WriteFile(shortPW, []byte("short11char\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rkPath := filepath.Join(dir, "rk.txt")
	_, err = SealSetup(Config{SealPasswordFile: shortPW, SealConfigFile: cfgFile}, SealSetupOptions{RecoveryKeyOut: rkPath})
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("short password: want ErrUsage, got %v", err)
	}
	if _, statErr := os.Stat(cfgFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("short password should not save settings, stat err = %v", statErr)
	}
	if _, statErr := os.Stat(rkPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("short password should not create recovery key, stat err = %v", statErr)
	}

	// 3. Setup with existing recovery key path refuses, does not overwrite, saves no settings.
	existingRK := filepath.Join(dir, "existing-rk.txt")
	if err := os.WriteFile(existingRK, []byte("precious-existing-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = SealSetup(Config{SealPasswordFile: pwFile, SealConfigFile: cfgFile}, SealSetupOptions{RecoveryKeyOut: existingRK})
	if err == nil {
		t.Fatal("expected error for existing recovery key file")
	}
	gotExisting, _ := os.ReadFile(existingRK)
	if string(gotExisting) != "precious-existing-content" {
		t.Fatalf("existing recovery key file was modified: %q", string(gotExisting))
	}
	if _, statErr := os.Stat(cfgFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("existing recovery key error should save no settings, stat err = %v", statErr)
	}

	// 4. Setup with unwritable recovery key path (missing parent dir) fails and saves no settings.
	unwritableRK := filepath.Join(dir, "no-such-dir", "rk.txt")
	_, err = SealSetup(Config{SealPasswordFile: pwFile, SealConfigFile: cfgFile}, SealSetupOptions{RecoveryKeyOut: unwritableRK})
	if err == nil {
		t.Fatal("expected error for unwritable recovery key path")
	}
	if _, statErr := os.Stat(cfgFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unwritable recovery key error should save no settings, stat err = %v", statErr)
	}

	// 5. Real setup succeeds, creates owner-only recovery key and owner-only settings without secrets.
	if _, err := SealSetup(Config{SealPasswordFile: pwFile, SealConfigFile: cfgFile}, SealSetupOptions{RecoveryKeyOut: rkPath}); err != nil {
		t.Fatalf("SealSetup: %v", err)
	}
	if err := ownerfile.Check(rkPath); err != nil {
		t.Errorf("recovery key permissions: %v", err)
	}
	if err := ownerfile.Check(cfgFile); err != nil {
		t.Errorf("settings permissions: %v", err)
	}
	settingsRaw, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(settingsRaw), "correct-sealing-password-123") {
		t.Fatal("settings file contains password")
	}

	// 6. Second setup without -replace refuses with message about older sealed backups.
	rkPath2 := filepath.Join(dir, "rk2.txt")
	_, err = SealSetup(Config{SealPasswordFile: pwFile, SealConfigFile: cfgFile}, SealSetupOptions{RecoveryKeyOut: rkPath2})
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("repeat setup without -replace: want ErrUsage, got %v", err)
	}
	if !strings.Contains(err.Error(), "older sealed backups") {
		t.Errorf("repeat setup error should mention older sealed backups, got: %v", err)
	}
	if _, statErr := os.Stat(rkPath2); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("refused repeat setup should not create rk2, stat err = %v", statErr)
	}

	// 7. Backup with wrong password refuses (ErrUsage) with required message and sends nothing.
	wrongPW := filepath.Join(dir, "wrong.txt")
	if err := os.WriteFile(wrongPW, []byte("wrong-sealing-password-9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrongCfg := cfg
	wrongCfg.SealPasswordFile = wrongPW
	_, err = Backup(wrongCfg, nil)
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("wrong password: want ErrUsage, got %v", err)
	}
	if !strings.Contains(err.Error(), "this is not the password sealing was set up with") {
		t.Fatalf("wrong password error = %q", err.Error())
	}
	if srv.requestCount() != 0 {
		t.Fatalf("wrong password sent %d requests, want 0", srv.requestCount())
	}

	// 8. Backup with right password succeeds!
	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("Backup after setup: %v", err)
	}
	if res.Files != 1 || res.ChunksPushed == 0 {
		t.Fatalf("unexpected backup result: %+v", res)
	}
}

func TestBackupSealed_UnprovenSettingsRefused(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "seal.json")
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("unproven-sealing-password-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	salt, err := chunkfmt.NewSealSalt()
	if err != nil {
		t.Fatal(err)
	}
	k, err := chunkfmt.DeriveSealKey("unproven-sealing-password-1", salt[:], sealDefaultIterations)
	if err != nil {
		t.Fatal(err)
	}
	// Write settings with empty recovery_proven_at.
	raw, _ := json.Marshal(sealSettings{
		Version:        sealSettingsVersion,
		KDF:            sealSettingsKDF,
		Iterations:     sealDefaultIterations,
		Salt:           salt[:],
		KeyFingerprint: k.Fingerprint(),
	})
	if err := os.WriteFile(cfgFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile
	cfg.Paths = []string{t.TempDir()}

	_, err = Backup(cfg, nil)
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("unproven settings: want ErrUsage, got %v", err)
	}
	if srv.requestCount() != 0 {
		t.Fatalf("unproven settings sent %d requests, want 0", srv.requestCount())
	}
}

func TestSealSetup_RemovesRecoveryKeyWhenSavingSettingsFails(t *testing.T) {
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("cleanup-recovery-key-pw-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepSibling := filepath.Join(dir, "unrelated.txt")
	if err := os.WriteFile(keepSibling, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("unwritable read-only settings directory", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX read-only directory permissions require non-root Unix")
		}
		roDir := filepath.Join(dir, "ro-settings")
		if err := os.MkdirAll(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

		rkPath := filepath.Join(dir, "rk-ro.txt")
		_, err := SealSetup(Config{
			SealPasswordFile: pwFile,
			SealConfigFile:   filepath.Join(roDir, "seal.json"),
		}, SealSetupOptions{
			RecoveryKeyOut: rkPath,
		})
		if err == nil {
			t.Fatal("expected error for unwritable settings directory")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "removed") {
			t.Errorf("error should state that recovery key was removed, got: %v", err)
		}
		if _, statErr := os.Stat(rkPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("recovery key %s still exists after failed setup (stat err = %v)", rkPath, statErr)
		}
		if _, statErr := os.Stat(keepSibling); statErr != nil {
			t.Fatalf("unrelated file was disturbed: %v", statErr)
		}
	})

	t.Run("settings target is a non-empty directory on replace", func(t *testing.T) {
		blockingDir := filepath.Join(dir, "blocking-dir")
		if err := os.MkdirAll(blockingDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(blockingDir, "inside"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		rkPath := filepath.Join(dir, "rk-dir.txt")
		_, err := SealSetup(Config{
			SealPasswordFile: pwFile,
			SealConfigFile:   blockingDir,
		}, SealSetupOptions{
			RecoveryKeyOut: rkPath,
			Replace:        true,
		})
		if err == nil {
			t.Fatal("expected error when settings path is a non-empty directory")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "removed") {
			t.Errorf("error should state that recovery key was removed, got: %v", err)
		}
		if _, statErr := os.Stat(rkPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("recovery key %s still exists after failed setup (stat err = %v)", rkPath, statErr)
		}
		if _, statErr := os.Stat(keepSibling); statErr != nil {
			t.Fatalf("unrelated file was disturbed: %v", statErr)
		}
	})
}

func TestSealSetup_RejectsSamePathAndExistingRecoveryKeyBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("distinct-paths-password-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("same file with -replace", func(t *testing.T) {
		same := filepath.Join(dir, "seal.json")
		sameDirty := filepath.Join(dir, ".", "sub", "..", "seal.json")
		_, err := SealSetup(Config{
			SealPasswordFile: pwFile,
			SealConfigFile:   same,
		}, SealSetupOptions{
			RecoveryKeyOut: sameDirty,
			Replace:        true,
		})
		if err == nil || !errors.Is(err, ErrUsage) {
			t.Fatalf("same path: want ErrUsage, got %v", err)
		}
		if _, statErr := os.Stat(same); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("same path should not create file %s (stat err = %v)", same, statErr)
		}
	})

	t.Run("default settings path collides with recovery-key-out", func(t *testing.T) {
		cfgDir := filepath.Join(dir, "default-cfg")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("EBS_AGENT_CONFIG_DIR", cfgDir)
		defaultSettings, err := sealSettingsPath(Config{})
		if err != nil {
			t.Fatalf("sealSettingsPath: %v", err)
		}
		_, err = SealSetup(Config{
			SealPasswordFile: pwFile,
		}, SealSetupOptions{
			RecoveryKeyOut: defaultSettings,
			Replace:        true,
		})
		if err == nil || !errors.Is(err, ErrUsage) {
			t.Fatalf("default settings collision: want ErrUsage, got %v", err)
		}
		if _, statErr := os.Stat(defaultSettings); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("default settings collision should not create %s (stat err = %v)", defaultSettings, statErr)
		}
	})

	t.Run("existing recovery key refused as ErrUsage before password prompt", func(t *testing.T) {
		t.Setenv(sealPasswordEnv, "")
		_ = os.Unsetenv(sealPasswordEnv)

		existingRK := filepath.Join(dir, "already-exists.txt")
		if err := os.WriteFile(existingRK, []byte("keep-original"), 0o600); err != nil {
			t.Fatal(err)
		}
		var promptBuf strings.Builder
		_, err := SealSetup(Config{
			SealConfigFile: filepath.Join(dir, "new-seal.json"),
		}, SealSetupOptions{
			RecoveryKeyOut: existingRK,
			Stdin:          strings.NewReader(""),
			PromptOut:      &promptBuf,
		})
		if err == nil || !errors.Is(err, ErrUsage) {
			t.Fatalf("existing recovery key: want ErrUsage, got %v", err)
		}
		if promptBuf.Len() != 0 {
			t.Fatalf("prompted for password despite existing recovery key: %q", promptBuf.String())
		}
		got, _ := os.ReadFile(existingRK)
		if string(got) != "keep-original" {
			t.Fatalf("existing recovery key modified: %q", string(got))
		}
	})
}
