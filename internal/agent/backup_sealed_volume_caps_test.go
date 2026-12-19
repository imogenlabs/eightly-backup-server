package agent

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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

	runCase := func(t *testing.T, headers []*tar.Header, wantFolders, wantLinks int) {
		t.Helper()
		srv, cfg := newFakeSealedServer(t)
		cfg.SealConfigFile = cfgFile
		cfg.SealPasswordFile = pwFile

		oldCap := maxSealedEntries
		maxSealedEntries = 5 // old entry cap is no longer enforced
		defer func() { maxSealedEntries = oldCap }()

		volTar := tarOf(t, headers...)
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
		res, err := Backup(cfg, nil)
		if err != nil {
			t.Fatalf("streamed volume over old entry cap failed: %v", err)
		}
		if res.Folders != wantFolders || res.Links != wantLinks {
			t.Fatalf("result = %+v, want folders=%d links=%d", res, wantFolders, wantLinks)
		}
		sess := srv.lastSession()
		if sess == nil || !sess.Finished || sess.Canceled || sess.PathFormat != chunkfmt.PathFormatSealedStream {
			t.Fatalf("expected finished format-4 session, got %+v", sess)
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
		runCase(t, headers, 61, 0)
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
		runCase(t, headers, 1, 61)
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
	maxSealedArchivePieces = 1 // old total piece cap is no longer enforced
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
	if err := s.emitPiece([]byte("second piece past old total cap")); err != nil {
		t.Fatalf("second emitPiece refused past old cap: %v", err)
	}
	if s.chunksTotal != 2 || len(s.archivePieces) != 2 {
		t.Fatalf("got chunksTotal=%d archivePieces=%d, want 2 and 2", s.chunksTotal, len(s.archivePieces))
	}

	// The per-piece plaintext bound must still be enforced.
	if err := s.emitPiece(make([]byte, chunkfmt.MaxSealedPiecePlaintext+1)); err == nil {
		t.Fatal("emitPiece accepted plaintext larger than MaxSealedPiecePlaintext")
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
	if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("session not finished as format 4: %+v", sess)
	}
	rkRaw, _ := os.ReadFile(rkFile)
	rk, err := chunkfmt.ParseSealRecoveryKey(string(rkRaw))
	if err != nil {
		t.Fatal(err)
	}
	arch, meta := openSealedStreamForTest(t, rk, sess)
	if len(arch.Files) != 2 {
		t.Fatalf("archive files = %+v, want 2", arch.Files)
	}
	if arch.Files[0].SHA256 != arch.Files[1].SHA256 {
		t.Fatalf("hard-linked file hashes differ: %+v", arch.Files)
	}
	if aliasMeta, ok := meta["volume/hlvol/alias.txt"]; !ok || aliasMeta.Hard != "volume/hlvol/orig.txt" {
		t.Fatalf("alias metadata = %+v (ok=%v), want Hard=volume/hlvol/orig.txt", aliasMeta, ok)
	}

	// Restore the format-4 backup and prove the streamed Docker volume hard link
	// comes back as a real hard link with the original contents.
	bt, err := time.Parse(time.RFC3339, sess.BackupTime)
	if err != nil {
		t.Fatalf("backup time %q: %v", sess.BackupTime, err)
	}
	manifest := &chunkfmt.Manifest{
		BackupType: sess.BackupType,
		BackupID:   sess.BackupID,
		BackupTime: bt,
		PathFormat: chunkfmt.PathFormatSealedStream,
	}
	for name, data := range sess.Files {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		})
	}
	fx := &sealedFixture{
		datastore:  cfg.Datastore,
		backupType: sess.BackupType,
		backupID:   sess.BackupID,
		backupTime: sess.BackupTime,
		manifest:   manifest,
		files:      sess.Files,
		chunks:     srv.chunks,
		pieceHits:  map[string]int{},
	}
	rcfg, _ := fx.serve(t)
	rcfg.SealPasswordFile = pwFile
	dest := filepath.Join(t.TempDir(), "restored")
	rres, err := RestoreWithOptions(rcfg, RestoreOptions{Dest: dest}, nil)
	if err != nil {
		t.Fatalf("format-4 restore of streamed volume hard link: %v", err)
	}
	origPath := filepath.Join(dest, "volume", "hlvol", "orig.txt")
	aliasPath := filepath.Join(dest, "volume", "hlvol", "alias.txt")
	gotOrig, err := os.ReadFile(origPath)
	if err != nil || !bytes.Equal(gotOrig, body) {
		t.Fatalf("restored orig.txt = (%q, %v), want %q", gotOrig, err, body)
	}
	gotAlias, err := os.ReadFile(aliasPath)
	if err != nil || !bytes.Equal(gotAlias, body) {
		t.Fatalf("restored alias.txt = (%q, %v), want %q", gotAlias, err, body)
	}
	fiOrig, err := os.Lstat(origPath)
	if err != nil {
		t.Fatalf("Lstat orig.txt: %v", err)
	}
	fiAlias, err := os.Lstat(aliasPath)
	if err != nil {
		t.Fatalf("Lstat alias.txt: %v", err)
	}
	if !os.SameFile(fiOrig, fiAlias) || rres.HardLinks != 1 {
		t.Fatalf("streamed volume hard link did not restore as hard link (SameFile=%v, HardLinks=%d)", os.SameFile(fiOrig, fiAlias), rres.HardLinks)
	}
}
