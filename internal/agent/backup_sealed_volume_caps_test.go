package agent

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestBackupSealed_StreamedVolumeDirsAndLinksStopAtEntryCap(t *testing.T) {
	const password = "volume-entry-cap-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)

	runCase := func(t *testing.T, headers []*tar.Header) {
		t.Helper()
		srv, cfg := newFakeSealedServer(t)
		cfg.SealConfigFile = cfgFile
		cfg.SealPasswordFile = pwFile

		oldCap := maxSealedEntries
		maxSealedEntries = 5
		defer func() { maxSealedEntries = oldCap }()

		volTar := tarOf(t, headers...)
		totalLen := int64(volTar.Len())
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

		cfg.Volumes = []string{"many_entries"}
		_, err := Backup(cfg, nil)
		if err == nil || !errors.Is(err, ErrUsage) {
			t.Fatalf("over entry cap: want ErrUsage, got %v", err)
		}
		if !strings.Contains(err.Error(), "split this into several backups with their own -id") {
			t.Fatalf("over entry cap error = %q", err.Error())
		}
		sess := srv.lastSession()
		if sess == nil || sess.Finished || !sess.Canceled {
			t.Fatalf("expected canceled unfinished session, got %+v", sess)
		}
		// Must stop as soon as the 5-entry cap is passed instead of reading the whole stream.
		if cr.read >= totalLen/2 {
			t.Fatalf("stream kept reading past entry cap: read %d of %d bytes", cr.read, totalLen)
		}
	}

	t.Run("folders only", func(t *testing.T) {
		headers := []*tar.Header{{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}}
		for i := 0; i < 60; i++ {
			headers = append(headers, &tar.Header{
				Name:     fmt.Sprintf("./dir-%03d/", i),
				Typeflag: tar.TypeDir,
				Mode:     0o755,
			})
		}
		runCase(t, headers)
	})

	t.Run("symlinks and hard-linked symlinks", func(t *testing.T) {
		headers := []*tar.Header{
			{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "./base-link", Typeflag: tar.TypeSymlink, Linkname: "target"},
		}
		for i := 0; i < 60; i++ {
			if i%2 == 0 {
				headers = append(headers, &tar.Header{
					Name:     fmt.Sprintf("./sym-%03d", i),
					Typeflag: tar.TypeSymlink,
					Linkname: "target",
				})
			} else {
				headers = append(headers, &tar.Header{
					Name:     fmt.Sprintf("./hlink-%03d", i),
					Typeflag: tar.TypeLink,
					Linkname: "./base-link",
				})
			}
		}
		runCase(t, headers)
	})
}

// TestHelperTarStreamProcess acts as a fake `docker cp` helper process for
// TestHelperFileReader_EarlyCloseStopsHelperProcess.
func TestHelperTarStreamProcess(t *testing.T) {
	mode := os.Getenv("EBS_TEST_TAR_HELPER")
	if mode == "" {
		return
	}
	marker := os.Getenv("EBS_TEST_TAR_MARKER")

	tw := tar.NewWriter(os.Stdout)
	switch mode {
	case "slow":
		const totalSize = 1 << 20
		if err := tw.WriteHeader(&tar.Header{Name: "big.bin", Typeflag: tar.TypeReg, Size: totalSize, Mode: 0o644}); err != nil {
			os.Exit(2)
		}
		chunk := bytes.Repeat([]byte("a"), 4096)
		if _, err := tw.Write(chunk); err != nil {
			os.Exit(2)
		}
		// Simulate a long-running docker cp streaming the rest of a huge file.
		rem := totalSize - len(chunk)
		for i := 0; i < 30 && rem > 0; i++ {
			time.Sleep(50 * time.Millisecond)
		}
		for rem > 0 {
			n := len(chunk)
			if n > rem {
				n = rem
			}
			if _, err := tw.Write(chunk[:n]); err != nil {
				os.Exit(0)
			}
			rem -= n
		}
		_ = tw.Close()
		if marker != "" {
			_ = os.WriteFile(marker, []byte("completed"), 0o600)
		}
	case "small":
		data := []byte("small-volume-file")
		if err := tw.WriteHeader(&tar.Header{Name: "small.bin", Typeflag: tar.TypeReg, Size: int64(len(data)), Mode: 0o644}); err != nil {
			os.Exit(2)
		}
		if _, err := tw.Write(data); err != nil {
			os.Exit(2)
		}
		_ = tw.Close()
	}
	os.Exit(0)
}

func startFakeHelperReader(t *testing.T, mode, marker string) *helperFileReader {
	t.Helper()
	cp := exec.Command(os.Args[0], "-test.run=^TestHelperTarStreamProcess$")
	cp.Env = append(os.Environ(), "EBS_TEST_TAR_HELPER="+mode, "EBS_TEST_TAR_MARKER="+marker)
	stdout, err := cp.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cp.Stderr = &stderr
	if err := cp.Start(); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(stdout)
	for {
		h, err := tr.Next()
		if err != nil {
			_ = cp.Process.Kill()
			_ = cp.Wait()
			t.Fatalf("read helper tar header: %v (stderr: %s)", err, stderr.String())
		}
		if h.Typeflag == tar.TypeReg {
			return &helperFileReader{tr: tr, stdout: stdout, cp: cp, stderr: &stderr}
		}
	}
}

func TestHelperFileReader_EarlyCloseStopsHelperProcess(t *testing.T) {
	t.Run("closing before EOF stops helper without draining", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "completed")
		h := startFakeHelperReader(t, "slow", marker)

		buf := make([]byte, 16)
		if _, err := io.ReadFull(h, buf); err != nil {
			_ = h.Close()
			t.Fatalf("ReadFull: %v", err)
		}

		start := time.Now()
		if err := h.Close(); err != nil {
			t.Fatalf("early Close() returned error: %v", err)
		}
		elapsed := time.Since(start)
		if elapsed >= time.Second {
			t.Fatalf("early Close() took %v (drained helper instead of stopping it)", elapsed)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("helper process ran to completion instead of being stopped (stat err = %v)", err)
		}
	})

	t.Run("reading to EOF closes cleanly", func(t *testing.T) {
		h := startFakeHelperReader(t, "small", "")
		got, err := io.ReadAll(h)
		if err != nil {
			_ = h.Close()
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != "small-volume-file" {
			t.Fatalf("got %q, want small-volume-file", got)
		}
		if err := h.Close(); err != nil {
			t.Fatalf("Close() after EOF: %v", err)
		}
	})
}

func TestSealedPieceStream_EmitPieceCapReturnsUsageError(t *testing.T) {
	oldCap := maxSealedArchivePieces
	maxSealedArchivePieces = 1
	defer func() { maxSealedArchivePieces = oldCap }()

	var key chunkfmt.SealKey
	key[0] = 0x55
	s := &sealedPieceStream{
		key:              key,
		pieceSealedSizes: map[string]uint64{},
		knownIDs:         map[string]bool{},
		batchQueued:      map[string]bool{},
	}

	if err := s.emitPiece([]byte("first piece")); err != nil {
		t.Fatalf("first emitPiece: %v", err)
	}
	err := s.emitPiece([]byte("second piece exceeds cap"))
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("second emitPiece err = %v, want ErrUsage", err)
	}
	if !strings.Contains(err.Error(), "larger than one sealed backup can hold (about 1 TB)") ||
		!strings.Contains(err.Error(), "split it into several backups with their own -id") {
		t.Fatalf("second emitPiece err = %q, want size-refusal wording with split-by-id advice", err.Error())
	}
}

func TestBackupSealed_StreamedVolumeHardLink(t *testing.T) {
	const password = "volume-hardlink-password-1"
	cfgFile, pwFile, rkFile := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	body := []byte("shared hard-linked volume payload")
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	if err := tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "./orig.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "./alias.txt", Typeflag: tar.TypeLink, Linkname: "./orig.txt", Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	savedCollect := collectVolumeFn
	savedStream := streamVolumeWithLinkReaderFn
	t.Cleanup(func() {
		collectVolumeFn = savedCollect
		streamVolumeWithLinkReaderFn = savedStream
	})
	collectVolumeFn = func(name string, rec *metaRecorder) ([]fileEntry, int, error) {
		return nil, 0, errVolumeNotReadable
	}

	var openLinkTargets []string
	streamVolumeWithLinkReaderFn = func(name string, rec *metaRecorder, each func(rel string, r io.Reader, linkTo string, openLink func(string) (io.ReadCloser, error)) error) (int, int, error) {
		openLink := func(target string) (io.ReadCloser, error) {
			openLinkTargets = append(openLinkTargets, target)
			if target != "volume/"+name+"/orig.txt" {
				return nil, fmt.Errorf("unexpected openLink target %q", target)
			}
			return io.NopCloser(bytes.NewReader(body)), nil
		}
		return eachTarFile(bytes.NewReader(tarBuf.Bytes()), "volume/"+name+"/", rec, func(rel string, r io.Reader, linkTo string) error {
			return each(rel, r, linkTo, openLink)
		})
	}

	cfg.Volumes = []string{"hlvol"}
	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("Backup streamed volume with hard link: %v", err)
	}
	if res.Files != 2 || res.BytesRead != int64(len(body)*2) {
		t.Fatalf("unexpected backup result: %+v", res)
	}
	if len(openLinkTargets) != 1 || openLinkTargets[0] != "volume/hlvol/orig.txt" {
		t.Fatalf("openLinkTargets = %v, want [volume/hlvol/orig.txt]", openLinkTargets)
	}

	sess := srv.lastSession()
	if sess == nil || !sess.Finished {
		t.Fatalf("session not finished: %+v", sess)
	}
	rkRaw, _ := os.ReadFile(rkFile)
	rk, err := chunkfmt.ParseSealRecoveryKey(string(rkRaw))
	if err != nil {
		t.Fatal(err)
	}
	plainArchive, err := chunkfmt.OpenArchive(rk, sess.Files[chunkfmt.SealHeaderFile], func(i int) ([]byte, error) {
		return sess.Files[chunkfmt.SealArchivePartName(i)], nil
	})
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}
	arch, meta, err := decodeSealedArchive(plainArchive, sess.BackupType, sess.BackupID, sess.BackupTime)
	if err != nil {
		t.Fatalf("decodeSealedArchive: %v", err)
	}
	if len(arch.Files) != 2 {
		t.Fatalf("archive files = %+v, want 2", arch.Files)
	}
	if arch.Files[0].SHA256 != arch.Files[1].SHA256 {
		t.Fatalf("hard-linked file hashes differ: %+v", arch.Files)
	}
	if aliasMeta, ok := meta["volume/hlvol/alias.txt"]; !ok || aliasMeta.Hard != "volume/hlvol/orig.txt" {
		t.Fatalf("alias metadata = %+v (ok=%v), want Hard=volume/hlvol/orig.txt", aliasMeta, ok)
	}
}
