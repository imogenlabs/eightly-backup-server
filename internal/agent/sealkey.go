package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const sealPasswordEnv = "EBS_SEAL_PASSWORD"

// loadSealPassword reads the sealing password from cfg.SealPasswordFile (first
// line, trimming only a trailing CR/LF) or else from EBS_SEAL_PASSWORD (exact
// bytes, no normalization). It refuses an empty password and never logs it.
func loadSealPassword(cfg Config) (string, error) {
	if cfg.SealPasswordFile != "" {
		data, err := os.ReadFile(cfg.SealPasswordFile)
		if err != nil {
			return "", fmt.Errorf("read sealing password file: %w", err)
		}
		// Windows Notepad may save the file with a UTF-8 byte order mark;
		// nobody types it, so it is not part of the password.
		line, _, _ := strings.Cut(strings.TrimPrefix(string(data), "\xef\xbb\xbf"), "\n")
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			return "", errors.New("sealing password file is empty")
		}
		return line, nil
	}
	if pw, ok := os.LookupEnv(sealPasswordEnv); ok {
		if pw == "" {
			return "", fmt.Errorf("%s is empty", sealPasswordEnv)
		}
		return pw, nil
	}
	return "", fmt.Errorf("no sealing password provided: pass -seal-password-file or set %s", sealPasswordEnv)
}

// hasSealKeySource reports whether any sealing key source was supplied
// (-seal-password-file, -seal-recovery-key, or EBS_SEAL_PASSWORD).
func hasSealKeySource(cfg Config) bool {
	return cfg.SealPasswordFile != "" || cfg.SealRecoveryKeyFile != "" || os.Getenv(sealPasswordEnv) != ""
}

// unsealedBackupWithKeyErr builds the refusal message when a caller supplies
// one or more sealing key sources for a backup that is not sealed. It names
// only the sources actually given and tells the owner plainly how to proceed.
func unsealedBackupWithKeyErr(cfg Config, action string) error {
	hasEnv := os.Getenv(sealPasswordEnv) != ""
	hasPwFile := cfg.SealPasswordFile != ""
	hasRK := cfg.SealRecoveryKeyFile != ""

	var given []string
	if hasEnv {
		given = append(given, sealPasswordEnv)
	}
	if hasPwFile {
		given = append(given, "-seal-password-file")
	}
	if hasRK {
		given = append(given, "-seal-recovery-key")
	}

	what := "a sealing key was given"
	switch {
	case (hasEnv || hasPwFile) && !hasRK:
		what = "a sealing password was given"
	case hasRK && !hasEnv && !hasPwFile:
		what = "a sealing recovery key was given"
	}

	var flags []string
	if hasPwFile {
		flags = append(flags, "-seal-password-file")
	}
	if hasRK {
		flags = append(flags, "-seal-recovery-key")
	}

	var undo string
	switch {
	case hasEnv && len(flags) > 0:
		undo = fmt.Sprintf("unset %s and leave out %s", sealPasswordEnv, strings.Join(flags, " and "))
	case hasEnv:
		undo = fmt.Sprintf("unset %s", sealPasswordEnv)
	case len(flags) > 0:
		undo = fmt.Sprintf("leave out %s", strings.Join(flags, " and "))
	}

	if action == "list" {
		if undo == "" {
			return errors.New("this backup is not sealed; use the dashboard's file list")
		}
		return fmt.Errorf("this backup is not sealed, and %s (%s); a sealing key only opens sealed backups. Use the dashboard's file list to browse it, or %s to restore it.",
			what, strings.Join(given, ", "), undo)
	}
	if undo == "" {
		return fmt.Errorf("this backup is not sealed; a sealing key only opens sealed backups")
	}
	capUndo := strings.ToUpper(undo[:1]) + undo[1:]
	return fmt.Errorf("this backup is not sealed, and %s (%s); a sealing key only opens sealed backups. %s to %s it.",
		what, strings.Join(given, ", "), capUndo, action)
}

// sealKeyFor obtains the sealing key for a backup whose seal.blob parsed to hdr.
// A recovery key file wins over password sources; otherwise the password is
// derived with the header's salt and iterations.
func sealKeyFor(cfg Config, hdr chunkfmt.SealHeader) (chunkfmt.SealKey, string, error) {
	if cfg.SealRecoveryKeyFile != "" {
		data, err := os.ReadFile(cfg.SealRecoveryKeyFile)
		if err != nil {
			return chunkfmt.SealKey{}, "", fmt.Errorf("read sealing recovery key: %w", err)
		}
		k, err := chunkfmt.ParseSealRecoveryKey(string(data))
		if err != nil {
			return chunkfmt.SealKey{}, "", err
		}
		return k, "recovery_key", nil
	}
	if cfg.SealPasswordFile == "" {
		if _, ok := os.LookupEnv(sealPasswordEnv); !ok {
			return chunkfmt.SealKey{}, "", fmt.Errorf("no sealing key provided: pass -seal-recovery-key, -seal-password-file, or set %s", sealPasswordEnv)
		}
	}
	pw, err := loadSealPassword(cfg)
	if err != nil {
		return chunkfmt.SealKey{}, "", err
	}
	k, err := chunkfmt.DeriveSealKey(pw, hdr.Salt, hdr.Iterations)
	if err != nil {
		return chunkfmt.SealKey{}, "", err
	}
	return k, "password", nil
}

// sealSettingsPath returns the path to the machine's sealing settings file:
// cfg.SealConfigFile when set, or seal.json inside the agent's config folder.
func sealSettingsPath(cfg Config) (string, error) {
	if cfg.SealConfigFile != "" {
		return cfg.SealConfigFile, nil
	}
	dir := os.Getenv("EBS_AGENT_CONFIG_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "ebs-agent")
	}
	return filepath.Join(dir, "seal.json"), nil
}
