package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
)

// ErrUsage marks errors caused by invalid command-line arguments, missing or
// unproven sealing setup, wrong sealing password, or sources over the entry cap
// so the CLI can exit with code 2.
var ErrUsage = errors.New("usage error")

type usageError struct{ err error }

func (e usageError) Error() string        { return e.err.Error() }
func (e usageError) Unwrap() error        { return e.err }
func (e usageError) Is(target error) bool { return target == ErrUsage }

func usageErr(format string, args ...interface{}) error {
	return usageError{err: fmt.Errorf(format, args...)}
}

func wrapUsageErr(err error) error {
	if err == nil {
		return nil
	}
	return usageError{err: err}
}

const (
	sealSettingsVersion   = 1
	sealSettingsKDF       = "pbkdf2-sha256"
	sealMinPasswordChars  = 12
	sealDefaultIterations = 600_000
	sealMinIterations     = 600_000
	sealMaxIterations     = 10_000_000
)

// SealSetupOptions configures `ebs-agent seal-setup`.
type SealSetupOptions struct {
	RecoveryKeyOut string    // required path where the recovery key file is written (O_EXCL, 0600)
	Replace        bool      // allow replacing existing sealing settings
	Stdin          io.Reader // interactive password input when neither file nor env is set
	PromptOut      io.Writer // where password prompts are written (usually stderr)
}

// SealSetupResult reports where seal-setup wrote the settings and recovery key.
type SealSetupResult struct {
	SettingsPath   string
	RecoveryKeyOut string
	Replaced       bool
}

type sealSettings struct {
	Version          int    `json:"version"`
	KDF              string `json:"kdf"`
	Iterations       int    `json:"iterations"`
	Salt             []byte `json:"salt"`
	KeyFingerprint   string `json:"key_fingerprint"`
	RecoveryProvenAt string `json:"recovery_proven_at"`
}

// SealSetup creates a new sealing key from the owner's password, writes and
// proves the recovery key on disk, and only then saves the machine's sealing
// settings (salt, iterations, key fingerprint, proof time; never the password
// or key).
func SealSetup(cfg Config, opts SealSetupOptions) (*SealSetupResult, error) {
	if opts.RecoveryKeyOut == "" {
		return nil, usageErr("-recovery-key-out is required")
	}

	settingsPath, err := sealSettingsPath(cfg)
	if err != nil {
		return nil, fmt.Errorf("locate sealing settings: %w", err)
	}
	same, err := sameFilePath(settingsPath, opts.RecoveryKeyOut)
	if err != nil {
		return nil, fmt.Errorf("compare sealing settings and recovery key paths: %w", err)
	}
	if same {
		return nil, usageErr("-seal-config and -recovery-key-out must be different files (%s)", opts.RecoveryKeyOut)
	}

	existed := false
	if _, err := os.Lstat(settingsPath); err == nil {
		existed = true
		if !opts.Replace {
			return nil, usageErr("sealing is already set up at %s; pass -replace to replace it (older sealed backups will still need the old password or recovery key)", settingsPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("check sealing settings %s: %w", settingsPath, err)
	}

	if _, err := os.Lstat(opts.RecoveryKeyOut); err == nil {
		return nil, usageErr("recovery key file %s already exists; choose a new path", opts.RecoveryKeyOut)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("check recovery key file %s: %w", opts.RecoveryKeyOut, err)
	}
	rkDir := filepath.Dir(opts.RecoveryKeyOut)
	if fi, err := os.Stat(rkDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, usageErr("recovery key folder %s does not exist", rkDir)
		}
		return nil, fmt.Errorf("check recovery key folder %s: %w", rkDir, err)
	} else if !fi.IsDir() {
		return nil, usageErr("recovery key parent %s is not a folder", rkDir)
	}

	pw, err := obtainSetupPassword(cfg, opts.Stdin, opts.PromptOut)
	if err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(pw) < sealMinPasswordChars {
		return nil, usageErr("sealing password must be at least %d characters", sealMinPasswordChars)
	}

	salt, err := chunkfmt.NewSealSalt()
	if err != nil {
		return nil, err
	}
	k, err := chunkfmt.DeriveSealKey(pw, salt[:], sealDefaultIterations)
	if err != nil {
		return nil, err
	}

	if err := writeRecoveryKeyExclusive(opts.RecoveryKeyOut, k); err != nil {
		return nil, err
	}
	removeCreatedRecoveryKey := func(cause error) error {
		if rerr := os.Remove(opts.RecoveryKeyOut); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("%w (could not remove recovery key %s: %v)", cause, opts.RecoveryKeyOut, rerr)
		}
		return fmt.Errorf("%w (removed recovery key %s)", cause, opts.RecoveryKeyOut)
	}
	if err := proveRecoveryKeyFile(opts.RecoveryKeyOut, k); err != nil {
		return nil, removeCreatedRecoveryKey(fmt.Errorf("verify recovery key at %s: %w", opts.RecoveryKeyOut, err))
	}

	// Guard against case-insensitive filesystems (APFS, NTFS, or case-insensitive
	// Linux mounts) or hard/symlink aliases where saving settings would overwrite
	// the newly written recovery key.
	if rkInfo, err := os.Lstat(opts.RecoveryKeyOut); err == nil {
		if setInfo, err := os.Lstat(settingsPath); err == nil && os.SameFile(rkInfo, setInfo) {
			return nil, removeCreatedRecoveryKey(usageErr("-seal-config and -recovery-key-out refer to the same file (%s)", opts.RecoveryKeyOut))
		}
	}

	settings := sealSettings{
		Version:          sealSettingsVersion,
		KDF:              sealSettingsKDF,
		Iterations:       sealDefaultIterations,
		Salt:             append([]byte(nil), salt[:]...),
		KeyFingerprint:   k.Fingerprint(),
		RecoveryProvenAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := saveSealSettings(settingsPath, settings, opts.Replace); err != nil {
		return nil, removeCreatedRecoveryKey(err)
	}

	return &SealSetupResult{
		SettingsPath:   settingsPath,
		RecoveryKeyOut: opts.RecoveryKeyOut,
		Replaced:       existed,
	}, nil
}

func obtainSetupPassword(cfg Config, stdin io.Reader, promptOut io.Writer) (string, error) {
	if cfg.SealPasswordFile != "" {
		pw, err := loadSealPassword(cfg)
		return pw, wrapUsageErr(err)
	}
	if _, ok := os.LookupEnv(sealPasswordEnv); ok {
		pw, err := loadSealPassword(cfg)
		return pw, wrapUsageErr(err)
	}
	return promptSealPasswordTwice(stdin, promptOut)
}

func promptSealPasswordTwice(stdin io.Reader, promptOut io.Writer) (string, error) {
	if stdin == nil {
		return "", usageErr("no sealing password provided: pass -seal-password-file, set %s, or run interactively", sealPasswordEnv)
	}
	pw1, err := readPromptPassword(stdin, promptOut, "Enter sealing password: ")
	if err != nil {
		return "", usageErr("read sealing password: %v", err)
	}
	pw2, err := readPromptPassword(stdin, promptOut, "Confirm sealing password: ")
	if err != nil {
		return "", usageErr("confirm sealing password: %v", err)
	}
	if subtle.ConstantTimeCompare([]byte(pw1), []byte(pw2)) != 1 {
		return "", usageErr("sealing passwords do not match")
	}
	if pw1 == "" {
		return "", usageErr("sealing password must be at least %d characters", sealMinPasswordChars)
	}
	return pw1, nil
}

func readPromptPassword(stdin io.Reader, promptOut io.Writer, prompt string) (string, error) {
	if promptOut != nil {
		fmt.Fprint(promptOut, prompt)
	}
	if f, ok := stdin.(*os.File); ok {
		if pw, isTTY, err := readPasswordFromTerminal(f); isTTY {
			if promptOut != nil {
				fmt.Fprintln(promptOut)
			}
			return pw, err
		}
	}
	return readLineExact(stdin)
}

// readLineExact reads bytes one at a time until '\n' or EOF so a second prompt
// on the same reader never loses buffered bytes. It trims only a trailing '\r'.
func readLineExact(r io.Reader) (string, error) {
	var buf []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			buf = append(buf, b[0])
		}
		if err == io.EOF {
			if len(buf) == 0 {
				return "", io.EOF
			}
			break
		}
		if err != nil {
			return "", err
		}
	}
	if len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
	}
	return string(buf), nil
}

func writeRecoveryKeyExclusive(path string, k chunkfmt.SealKey) error {
	f, err := ownerfile.CreateNew(path)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return usageErr("recovery key file %s already exists; choose a new path", path)
		}
		return fmt.Errorf("create recovery key file %s: %w", path, err)
	}
	content := chunkfmt.FormatSealRecoveryKey(k)
	_, werr := io.WriteString(f, content)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write recovery key file %s: %w", path, err)
	}
	return nil
}

func proveRecoveryKeyFile(path string, pwKey chunkfmt.SealKey) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read back recovery key: %w", err)
	}
	rk, err := chunkfmt.ParseSealRecoveryKey(string(raw))
	if err != nil {
		return fmt.Errorf("parse recovery key: %w", err)
	}
	var testPlain [64]byte
	if _, err := io.ReadFull(rand.Reader, testPlain[:]); err != nil {
		return fmt.Errorf("generate test piece: %w", err)
	}
	id, sealed, err := chunkfmt.SealPiece(pwKey, testPlain[:])
	if err != nil {
		return fmt.Errorf("seal test piece: %w", err)
	}
	opened, err := chunkfmt.OpenPiece(rk, id, sealed)
	if err != nil {
		return fmt.Errorf("open test piece with recovery key: %w", err)
	}
	if subtle.ConstantTimeCompare(opened, testPlain[:]) != 1 {
		return errors.New("opened test piece did not match original")
	}
	return nil
}

func saveSealSettings(path string, settings sealSettings, replace bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create sealing settings folder %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sealing settings: %w", err)
	}
	data = append(data, '\n')

	if !replace {
		f, err := ownerfile.CreateNew(path)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return usageErr("sealing is already set up at %s; pass -replace to replace it (older sealed backups will still need the old password or recovery key)", path)
			}
			return fmt.Errorf("create sealing settings %s: %w", path, err)
		}
		_, werr := f.Write(data)
		serr := f.Sync()
		cerr := f.Close()
		if err := errors.Join(werr, serr, cerr); err != nil {
			_ = os.Remove(path)
			return fmt.Errorf("write sealing settings %s: %w", path, err)
		}
		return nil
	}

	tmp, err := ownerfile.CreateTemp(dir, ".seal-settings-")
	if err != nil {
		return fmt.Errorf("create temporary sealing settings in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(data)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write temporary sealing settings: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace sealing settings %s: %w", path, err)
	}
	return nil
}

func loadProvenSealSettings(cfg Config) (sealSettings, error) {
	path, err := sealSettingsPath(cfg)
	if err != nil {
		return sealSettings{}, fmt.Errorf("locate sealing settings: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sealSettings{}, usageErr("sealing is not set up on this machine (%s not found); run `ebs-agent seal-setup -recovery-key-out <file>` first", path)
		}
		return sealSettings{}, fmt.Errorf("read sealing settings %s: %w", path, err)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s sealSettings
	if err := dec.Decode(&s); err != nil {
		return sealSettings{}, usageErr("sealing settings %s are invalid: %v; run `ebs-agent seal-setup -replace -recovery-key-out <file>`", path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return sealSettings{}, usageErr("sealing settings %s have unexpected trailing data", path)
	}
	if s.Version != sealSettingsVersion {
		return sealSettings{}, usageErr("sealing settings %s have unsupported version %d", path, s.Version)
	}
	if s.KDF != sealSettingsKDF {
		return sealSettings{}, usageErr("sealing settings %s have unsupported KDF %q", path, s.KDF)
	}
	if s.Iterations < sealMinIterations || s.Iterations > sealMaxIterations {
		return sealSettings{}, usageErr("sealing settings %s have iterations %d outside %d..%d", path, s.Iterations, sealMinIterations, sealMaxIterations)
	}
	if len(s.Salt) != 32 {
		return sealSettings{}, usageErr("sealing settings %s have invalid salt length %d", path, len(s.Salt))
	}
	if !isLowerHex64(s.KeyFingerprint) {
		return sealSettings{}, usageErr("sealing settings %s have invalid key fingerprint", path)
	}
	if s.RecoveryProvenAt == "" {
		return sealSettings{}, usageErr("sealing settings %s have no proven recovery key; run `ebs-agent seal-setup -replace -recovery-key-out <file>`", path)
	}
	if _, err := time.Parse(time.RFC3339, s.RecoveryProvenAt); err != nil {
		return sealSettings{}, usageErr("sealing settings %s have invalid recovery proof time: %v", path, err)
	}
	return s, nil
}

func sameFilePath(a, b string) (bool, error) {
	absA, err := canonicalPathForCompare(a)
	if err != nil {
		return false, err
	}
	absB, err := canonicalPathForCompare(b)
	if err != nil {
		return false, err
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(absA, absB), nil
	}
	return absA == absB, nil
}

func canonicalPathForCompare(p string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(parent, filepath.Base(abs)), nil
	}
	return abs, nil
}
