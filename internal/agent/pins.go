package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/ownerfile"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
)

func pinPath(host string, port int) (string, error) {
	dir := os.Getenv("EBS_AGENT_CONFIG_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "ebs-agent")
	}
	if port == 0 {
		port = 443
	}
	endpoint := net.JoinHostPort(strings.ToLower(strings.Trim(host, "[]")), strconv.Itoa(port))
	key := sha256.Sum256([]byte(endpoint))
	return filepath.Join(dir, "pins", hex.EncodeToString(key[:])+".fingerprint"), nil
}

func readPin(path string) (string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	fp := tlspin.Normalize(string(data))
	raw, err := hex.DecodeString(fp)
	if err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("invalid stored TLS fingerprint")
	}
	return fp, nil
}

func pinError(path string, err error) error {
	return fmt.Errorf("%w; verify the server fingerprint in Security > Agents, then replace the saved pin in %s only if the certificate change was expected", err, path)
}

// Publish the complete pin without replacing another process's first contact.
func storePin(path, fp string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".pin-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := ownerfile.Restrict(f); err != nil {
		f.Close()
		return err
	}
	_, writeErr := f.WriteString(fp + "\n")
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		saved, err := readPin(path)
		if err != nil {
			return err
		}
		if saved != fp {
			return fmt.Errorf("TLS fingerprint mismatch with saved pin")
		}
	}
	return nil
}
