package agent

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Finding #6: seal-setup -replace must not overwrite the newly created recovery
// key when -seal-config and -recovery-key-out differ only in case on a
// case-insensitive filesystem (such as default macOS APFS).
func TestSealSetup_CaseCollisionOnReplaceRefused(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("case-insensitive default filesystem test targets darwin/windows")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "seal.json")
	rkPath := filepath.Join(dir, "SEAL.JSON")
	pwFile := writePasswordFile(t, "case-collision-password-123")

	_, err := SealSetup(Config{
		SealConfigFile:   cfgPath,
		SealPasswordFile: pwFile,
	}, SealSetupOptions{
		RecoveryKeyOut: rkPath,
		Replace:        true,
	})
	if err == nil {
		t.Fatal("SealSetup succeeded when -seal-config and -recovery-key-out differed only by case")
	}
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("err = %v, want ErrUsage", err)
	}
}

// Finding #24 (os.Lstat part): SealSetup pre-prompt check must use os.Lstat
// so a dangling symlink at settingsPath is rejected before prompting without
// -replace. (Rejecting a directory before prompting with -replace conflicts
// with existing TestSealSetup_RemovesRecoveryKeyWhenSavingSettingsFails.)
func TestSealSetup_PrePromptRejectsDanglingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	dir := t.TempDir()
	settingsLink := filepath.Join(dir, "seal.json")
	if err := os.Symlink(filepath.Join(dir, "does-not-exist.json"), settingsLink); err != nil {
		t.Fatal(err)
	}
	_, err := SealSetup(Config{SealConfigFile: settingsLink}, SealSetupOptions{
		RecoveryKeyOut: filepath.Join(dir, "rk.txt"),
		Replace:        false,
		Stdin:          nil,
	})
	if err == nil {
		t.Fatal("SealSetup accepted a dangling symlink at -seal-config without -replace")
	}
	if !errors.Is(err, ErrUsage) || strings.Contains(err.Error(), "no sealing password") {
		t.Fatalf("err = %v, want pre-prompt ErrUsage rejecting existing symlink", err)
	}
}

// Finding #18: streamed Docker volume tar handling must validate hard-link
// targets, reject non-regular first headers in helper tar extraction, and
// short-circuit on rec.conflict.
func TestStreamedVolumeTarValidation(t *testing.T) {
	t.Run("eachTarFile short-circuits on rec.conflict", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, name := range []string{"a.txt", "b.txt"} {
			body := []byte("hello")
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}

		// Pre-populate a path conflict for volume/v/a.txt.
		rec := &metaRecorder{}
		rec.add(metaEntry{Path: "volume/v/a.txt", Kind: kindDir})
		seen := 0
		_, _, err := eachTarFile(&buf, "volume/v/", rec, func(rel string, r io.Reader, linkTo string) error {
			seen++
			_, _ = io.Copy(io.Discard, r)
			return nil
		})
		if err == nil {
			t.Fatal("eachTarFile did not return error on metadata conflict")
		}
		if seen != 1 {
			t.Fatalf("eachTarFile processed %d files after conflict on first file, want 1", seen)
		}
	})

	t.Run("backupSealed rejects out-of-order hard-link target in streamed volume", func(t *testing.T) {
		dir := t.TempDir()
		pw := "streamed-link-password-123"
		pwFile := writePasswordFile(t, pw)
		cfgPath := filepath.Join(dir, "seal.json")
		rkPath := filepath.Join(dir, "rk.txt")
		if _, err := SealSetup(Config{SealConfigFile: cfgPath, SealPasswordFile: pwFile}, SealSetupOptions{RecoveryKeyOut: rkPath}); err != nil {
			t.Fatal(err)
		}

		_, cfg := newFakeSealedServer(t)
		cfg.BackupID = "volhost"
		cfg.Volumes = []string{"myvol"}
		cfg.SealConfigFile = cfgPath
		cfg.SealPasswordFile = pwFile

		origCollect := collectVolumeFn
		collectVolumeFn = func(name string, rec *metaRecorder) ([]fileEntry, int, error) {
			return nil, 0, errVolumeNotReadable
		}
		t.Cleanup(func() { collectVolumeFn = origCollect })

		origStream := streamVolumeWithLinkReaderFn
		streamVolumeWithLinkReaderFn = func(name string, rec *metaRecorder, each func(rel string, r io.Reader, linkTo string, openLink func(string) (io.ReadCloser, error)) error) (int, int, error) {
			// Emit a hard link pointing to a target that was NEVER seen before it.
			err := each("volume/"+name+"/link.txt", strings.NewReader(""), "volume/"+name+"/not-seen-yet.txt", func(string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader("unexpected")), nil
			})
			return 0, 0, err
		}
		t.Cleanup(func() { streamVolumeWithLinkReaderFn = origStream })

		_, err := Backup(cfg, nil)
		if err == nil {
			t.Fatal("backupSealed accepted out-of-order hard-link target in streamed volume")
		}
	})
}

// Finding #26.1: backupSealed must refuse an empty result when every item was
// skipped (0 files, 0 links, 0 dirs), and walkTree must stop early when
// rec.maxEntries is exceeded.
func TestBackupSealed_EmptySkippedSourceAndWalkTreeEarlyStop(t *testing.T) {
	t.Run("walkTree stops early when maxEntries exceeded", func(t *testing.T) {
		root := t.TempDir()
		for i := 0; i < 20; i++ {
			name := filepath.Join(root, "f"+string(rune('a'+i))+".txt")
			if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		rec := &metaRecorder{maxEntries: 5}
		files, _, err := walkTree(root, "root/", rec)
		if err == nil && len(files) >= 20 {
			t.Fatalf("walkTree walked all %d files despite maxEntries=5", len(files))
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("backupSealed refuses source containing only a skipped item (0 files, 0 links, 0 dirs)", func(t *testing.T) {
			dir := t.TempDir()
			pw := "fifo-only-password-123"
			pwFile := writePasswordFile(t, pw)
			cfgPath := filepath.Join(dir, "seal.json")
			rkPath := filepath.Join(dir, "rk.txt")
			if _, err := SealSetup(Config{SealConfigFile: cfgPath, SealPasswordFile: pwFile}, SealSetupOptions{RecoveryKeyOut: rkPath}); err != nil {
				t.Fatal(err)
			}
			// A symlink to a non-regular entry or a named pipe: use a Unix socket
			// or a file that openSourceFile treats as not regular (FIFO via mkfifo?
			// Wait: create a file and replace via a directory/symlink? Better: use
			// a real FIFO or symlink to /dev/null!).
			// /dev/null is a character device on Unix, so collectSources passes it
			// as a single non-dir entry and openSourceFile returns errNotAFile!
			_, cfg := newFakeSealedServer(t)
			cfg.BackupID = "fifohost"
			cfg.Paths = []string{"/dev/null"}
			cfg.SealConfigFile = cfgPath
			cfg.SealPasswordFile = pwFile

			_, err := Backup(cfg, nil)
			if err == nil {
				t.Fatal("backupSealed committed a 0-entry snapshot for /dev/null, want error")
			}
		})
	}
}

// Finding #26.3: filterSealedRestore must not let an orphan kindFile metadata
// entry (absent from allFiles) satisfy -path without restoring any file.
func TestFilterSealedRestore_OrphanFileMetaDoesNotSatisfyPath(t *testing.T) {
	allFiles := []restoreFile{{rel: "docs/real.txt"}}
	allMeta := map[string]metaEntry{
		"docs":            {Path: "docs", Kind: kindDir},
		"docs/real.txt":   {Path: "docs/real.txt", Kind: kindFile},
		"docs/orphan.txt": {Path: "docs/orphan.txt", Kind: kindFile},
	}
	plan, err := planRestore(allFiles, allMeta, true)
	if err != nil {
		t.Fatal(err)
	}
	files, _, _, err := filterSealedRestore(allFiles, allMeta, metaHeader{V: metaVersion}, plan, []string{"docs/orphan.txt"})
	if err == nil {
		t.Fatalf("filterSealedRestore matched orphan file meta and returned %d files, want error", len(files))
	}
}

// Finding #18.2: nextRegularTarHeader must fail if the first tar entry is not
// a regular file (e.g., a directory replaced the hard-link target).
func TestNextRegularTarHeader_RejectsLeadingDirectory(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "dir/", Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	body := []byte("inside-dir")
	if err := tw.WriteHeader(&tar.Header{Name: "dir/file.txt", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	tr := tar.NewReader(&buf)
	if err := nextRegularTarHeader(tr, "dir"); err == nil {
		t.Fatal("nextRegularTarHeader looped past leading directory entry, want error")
	}
}

// Finding #26.2: on Windows, only valid Unix symlinks whose paths fail Windows
// character rules (':' or '\') may be skipped; malformed link entries must fail.
func TestCheckMetaEntryForOS_WindowsLinkValidation(t *testing.T) {
	unixColonLink := metaEntry{Path: "docs/a:b", Kind: kindLink, Target: "target.txt"}
	if checkMetaEntryForOS(unixColonLink, "windows") == nil {
		t.Fatal("expected Windows check to reject colon path")
	}
	if checkMetaEntryForOS(unixColonLink, "linux") != nil {
		t.Fatal("expected Linux check to accept valid colon symlink so Windows may skip it")
	}

	malformedLink := metaEntry{Path: "docs/a:b", Kind: kindLink, Target: ""}
	if checkMetaEntryForOS(malformedLink, "linux") == nil {
		t.Fatal("expected Linux check to reject link with empty target")
	}
	traversalLink := metaEntry{Path: "../escape", Kind: kindLink, Target: "x"}
	if checkMetaEntryForOS(traversalLink, "linux") == nil {
		t.Fatal("expected Linux check to reject traversal path")
	}
}
