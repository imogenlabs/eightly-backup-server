package agent

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestBackupSealed_SizeCapRefusesBeforeSending(t *testing.T) {
	const password = "size-cap-sealing-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	oldCap := maxSealedArchivePieces
	maxSealedArchivePieces = 1 // old 512 KiB budget is no longer enforced
	defer func() { maxSealedArchivePieces = oldCap }()

	t.Run("directory over old budget succeeds", func(t *testing.T) {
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

		res, err := Backup(c, nil)
		if err != nil {
			t.Fatalf("directory over old size cap failed: %v", err)
		}
		if res.Files != 2 || res.BytesRead != int64(len(chunk)*2) {
			t.Fatalf("unexpected backup result: %+v", res)
		}
		sess := srv.lastSession()
		if sess == nil || !sess.Finished || sess.Canceled || sess.PathFormat != chunkfmt.PathFormatSealedStream {
			t.Fatalf("expected finished format-4 session, got %+v", sess)
		}
	})

	t.Run("single file over old budget succeeds", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "big.bin")
		size := sealedAvgChunkSize + 1
		if err := os.WriteFile(filePath, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		c := cfg
		c.Paths = []string{filePath}

		res, err := Backup(c, nil)
		if err != nil {
			t.Fatalf("single file over old size cap failed: %v", err)
		}
		if res.Files != 1 || res.BytesRead != int64(size) {
			t.Fatalf("unexpected backup result: %+v", res)
		}
		sess := srv.lastSession()
		if sess == nil || !sess.Finished || sess.Canceled || sess.PathFormat != chunkfmt.PathFormatSealedStream {
			t.Fatalf("expected finished format-4 session, got %+v", sess)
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
	maxSealedArchivePieces = 1 // old 512 KiB budget is no longer enforced
	defer func() { maxSealedArchivePieces = oldCap }()

	// Regular file takes 300 KiB.
	src := filepath.Join(t.TempDir(), "hostdata")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "local.bin"), bytes.Repeat([]byte("l"), 300<<10), 0o644); err != nil {
		t.Fatal(err)
	}

	// Streamed Docker volume holds a 2 MiB file; combined with the 300 KiB local
	// file it exceeds the old 512 KiB budget and must now complete cleanly.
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

	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("streamed volume over old budget failed: %v", err)
	}
	wantBytes := int64((300 << 10) + (2 << 20))
	if res.Files != 2 || res.BytesRead != wantBytes {
		t.Fatalf("result = %+v, want 2 files / %d bytes", res, wantBytes)
	}
	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.Canceled || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("expected finished format-4 session, got %+v", sess)
	}
	// Entire 2 MiB volume stream must have been read, with every sealed piece <= 4 MiB.
	if cr.read < 2<<20 {
		t.Fatalf("volume stream stopped early: read %d bytes, want >= %d", cr.read, 2<<20)
	}
	srv.mu.Lock()
	for id, body := range srv.chunks {
		if len(body) > 4<<20 {
			t.Errorf("sealed piece %s is %d bytes, exceeds 4 MiB per-piece bound", id, len(body))
		}
	}
	srv.mu.Unlock()
}
