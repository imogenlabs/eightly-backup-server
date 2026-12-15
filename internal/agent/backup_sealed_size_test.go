package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupSealed_SizeCapRefusesBeforeSending(t *testing.T) {
	const password = "size-cap-sealing-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	oldCap := maxSealedArchivePieces
	maxSealedArchivePieces = 1 // 1 * 512 KiB = 512 KiB budget
	defer func() { maxSealedArchivePieces = oldCap }()

	t.Run("directory over budget sends nothing", func(t *testing.T) {
		src := filepath.Join(t.TempDir(), "oversize")
		if err := os.MkdirAll(src, 0o755); err != nil {
			t.Fatal(err)
		}
		chunk := bytes.Repeat([]byte("a"), 300<<10)
		if err := os.WriteFile(filepath.Join(src, "part1.bin"), chunk, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "part2.bin"), chunk, 0o644); err != nil {
			t.Fatal(err)
		}
		c := cfg
		c.Paths = []string{src}

		_, err := Backup(c, nil)
		if err == nil || !errors.Is(err, ErrUsage) {
			t.Fatalf("over size cap: want ErrUsage, got %v", err)
		}
		if !strings.Contains(err.Error(), "larger than one sealed backup can hold (about 1 TB)") ||
			!strings.Contains(err.Error(), "split it into several backups with their own -id") {
			t.Fatalf("over size cap error = %q", err.Error())
		}
		if srv.requestCount() != 0 {
			t.Fatalf("over size cap sent %d requests, want 0", srv.requestCount())
		}
	})

	t.Run("single file over budget sends nothing", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "big.bin")
		if err := os.WriteFile(filePath, make([]byte, sealedAvgChunkSize+1), 0o644); err != nil {
			t.Fatal(err)
		}
		c := cfg
		c.Paths = []string{filePath}

		_, err := Backup(c, nil)
		if err == nil || !errors.Is(err, ErrUsage) {
			t.Fatalf("single file over size cap: want ErrUsage, got %v", err)
		}
		if srv.requestCount() != 0 {
			t.Fatalf("single file over size cap sent %d requests, want 0", srv.requestCount())
		}
	})
}
