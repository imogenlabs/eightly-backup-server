package agent

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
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

type countingReader struct {
	r    io.Reader
	read int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

func TestBackupSealed_StreamedVolumeSizeCapStopsWhenBudgetPassed(t *testing.T) {
	const password = "volume-size-cap-sealing-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	oldCap := maxSealedArchivePieces
	maxSealedArchivePieces = 1 // 512 KiB budget
	defer func() { maxSealedArchivePieces = oldCap }()

	// Regular file takes 300 KiB (fits inside 512 KiB pre-flight check).
	src := filepath.Join(t.TempDir(), "hostdata")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "local.bin"), bytes.Repeat([]byte("l"), 300<<10), 0o644); err != nil {
		t.Fatal(err)
	}

	// Streamed Docker volume holds a 2 MiB file; combined with the 300 KiB local
	// file it crosses the 512 KiB budget after ~212 KiB of volume data.
	volTar := tarOf(t,
		&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "./huge.bin", Typeflag: tar.TypeReg, Size: 2 << 20, Mode: 0o644},
	)
	cr := &countingReader{r: volTar}

	savedCollect := collectVolumeFn
	savedStream := streamVolumeWithLinkReaderFn
	t.Cleanup(func() {
		collectVolumeFn = savedCollect
		streamVolumeWithLinkReaderFn = savedStream
	})
	collectVolumeFn = func(name string, rec *metaRecorder) ([]fileEntry, int, error) {
		return nil, 0, errVolumeNotReadable
	}
	streamVolumeWithLinkReaderFn = func(name string, rec *metaRecorder, each func(rel string, r io.Reader, linkTo string, openLink func(string) (io.ReadCloser, error)) error) (int, int, error) {
		return eachTarFile(cr, "volume/"+name+"/", rec, func(rel string, r io.Reader, linkTo string) error {
			return each(rel, r, linkTo, nil)
		})
	}

	cfg.Paths = []string{src}
	cfg.Volumes = []string{"app_data"}

	_, err := Backup(cfg, nil)
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("streamed volume over budget: want ErrUsage, got %v", err)
	}
	if !strings.Contains(err.Error(), "larger than one sealed backup can hold (about 1 TB)") ||
		!strings.Contains(err.Error(), "split it into several backups with their own -id") {
		t.Fatalf("streamed volume error = %q", err.Error())
	}
	sess := srv.lastSession()
	if sess == nil || sess.Finished || !sess.Canceled {
		t.Fatalf("expected canceled unfinished session, got %+v", sess)
	}
	// Must have stopped as soon as the budget was crossed rather than reading all 2 MiB.
	if cr.read >= 512<<10 {
		t.Fatalf("volume stream kept reading past budget: read %d bytes", cr.read)
	}
}
