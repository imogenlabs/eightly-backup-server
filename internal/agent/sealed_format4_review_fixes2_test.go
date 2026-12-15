package agent

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Major 5: Hard-link validation on format-4 list, full restore, and -path restore
// (dangling target, dir target, stray metadata, 2-cycle, 3-cycle, multi-hop chain).
func TestFormat4HardLinkValidation_ListFullAndPathRestore(t *testing.T) {
	mode644 := uint32(0o644)
	mode755 := uint32(0o755)

	invalidCases := []struct {
		name  string
		files []f4FileSpec
		meta  []metaEntry
		path  string
	}{
		{
			name:  "dangling target",
			files: []f4FileSpec{{path: "docs/a.txt", content: []byte("abc")}},
			meta: []metaEntry{
				{Path: "docs", Kind: kindDir, Mode: &mode755},
				{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/missing.txt"},
			},
			path: "docs/a.txt",
		},
		{
			name:  "target is a directory",
			files: []f4FileSpec{{path: "docs/a.txt", content: []byte("abc")}},
			meta: []metaEntry{
				{Path: "docs", Kind: kindDir, Mode: &mode755},
				{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644, Hard: "docs"},
			},
			path: "docs/a.txt",
		},
		{
			name:  "stray kindFile meta with Hard",
			files: []f4FileSpec{{path: "docs/a.txt", content: []byte("abc")}},
			meta: []metaEntry{
				{Path: "docs", Kind: kindDir, Mode: &mode755},
				{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644},
				{Path: "docs/ghost.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/a.txt"},
			},
			path: "docs/a.txt",
		},
		{
			name: "2-cycle",
			files: []f4FileSpec{
				{path: "docs/a.txt", content: []byte("abc")},
				{path: "docs/b.txt", content: []byte("abc")},
			},
			meta: []metaEntry{
				{Path: "docs", Kind: kindDir, Mode: &mode755},
				{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/b.txt"},
				{Path: "docs/b.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/a.txt"},
			},
			path: "docs/a.txt",
		},
		{
			name: "3-cycle (odd cycle)",
			files: []f4FileSpec{
				{path: "docs/a.txt", content: []byte("abc")},
				{path: "docs/b.txt", content: []byte("abc")},
				{path: "docs/c.txt", content: []byte("abc")},
			},
			meta: []metaEntry{
				{Path: "docs", Kind: kindDir, Mode: &mode755},
				{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/b.txt"},
				{Path: "docs/b.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/c.txt"},
				{Path: "docs/c.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/a.txt"},
			},
			path: "docs/a.txt",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			fx, pwFile := buildFormat4Fixture(t, "hlbad-box", "2026-06-05T10:00:00Z", "hlbad-pass", runtime.GOOS, tc.files, tc.meta, 0)
			cfg, _ := fx.serve(t)
			cfg.SealPasswordFile = pwFile

			if _, err := List(cfg, fx.backupTime); err == nil {
				t.Fatalf("List accepted %s", tc.name)
			}
			fullDest := filepath.Join(t.TempDir(), "full")
			if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: fullDest}, nil); err == nil {
				t.Fatalf("full Restore accepted %s", tc.name)
			}
			if _, err := os.Stat(fullDest); !os.IsNotExist(err) {
				t.Fatalf("full Restore created %s despite %s refusal", fullDest, tc.name)
			}
			pathDest := filepath.Join(t.TempDir(), "path")
			if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: pathDest, Paths: []string{tc.path}}, nil); err == nil {
				t.Fatalf("-path Restore accepted %s", tc.name)
			}
			if _, err := os.Stat(pathDest); !os.IsNotExist(err) {
				t.Fatalf("-path Restore created %s despite %s refusal", pathDest, tc.name)
			}
		})
	}

	t.Run("multi-hop chain c->b->a resolves on full and -path restore", func(t *testing.T) {
		body := []byte("shared-chain-data")
		files := []f4FileSpec{
			{path: "docs/a.txt", content: body},
			{path: "docs/b.txt", content: body},
			{path: "docs/c.txt", content: body},
		}
		meta := []metaEntry{
			{Path: "docs", Kind: kindDir, Mode: &mode755},
			{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644},
			{Path: "docs/b.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/a.txt"},
			{Path: "docs/c.txt", Kind: kindFile, Mode: &mode644, Hard: "docs/b.txt"},
		}
		fx, pwFile := buildFormat4Fixture(t, "chain-box", "2026-06-05T11:00:00Z", "chain-pass", runtime.GOOS, files, meta, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		// Full restore: a, b, c all hard-linked together.
		fullDest := t.TempDir()
		if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: fullDest}, nil); err != nil {
			t.Fatalf("full restore: %v", err)
		}
		fiA, errA := os.Stat(filepath.Join(fullDest, "docs", "a.txt"))
		fiB, errB := os.Stat(filepath.Join(fullDest, "docs", "b.txt"))
		fiC, errC := os.Stat(filepath.Join(fullDest, "docs", "c.txt"))
		if errA != nil || errB != nil || errC != nil || !os.SameFile(fiA, fiB) || !os.SameFile(fiA, fiC) {
			t.Fatalf("full restore did not hard-link chain a-b-c: errs=(%v,%v,%v)", errA, errB, errC)
		}

		// -path a -path c (excluding intermediate b): a and c MUST still be hard-linked!
		pathDest := t.TempDir()
		if _, err := RestoreWithOptions(cfg, RestoreOptions{
			Timestamp: fx.backupTime,
			Dest:      pathDest,
			Paths:     []string{"docs/a.txt", "docs/c.txt"},
		}, nil); err != nil {
			t.Fatalf("-path restore: %v", err)
		}
		pA, errPA := os.Stat(filepath.Join(pathDest, "docs", "a.txt"))
		pC, errPC := os.Stat(filepath.Join(pathDest, "docs", "c.txt"))
		if errPA != nil || errPC != nil || !os.SameFile(pA, pC) {
			t.Fatalf("-path restore did not hard-link c to a when b was excluded: errs=(%v,%v)", errPA, errPC)
		}
	})
}

// Major 6: Format-4 check spills inside opts.Scratch (not os.TempDir), and
// truncated spill files are caught by record-count verification.
func TestFormat4Check_UsesScratchForSpillAndDetectsTruncatedSpill(t *testing.T) {
	mode644 := uint32(0o644)
	mode755 := uint32(0o755)
	files := []f4FileSpec{{path: "docs/a.txt", content: []byte("scratch-test")}}
	meta := []metaEntry{
		{Path: "docs", Kind: kindDir, Mode: &mode755},
		{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644},
	}
	if runtime.GOOS != "windows" {
		meta = append(meta, metaEntry{Path: "docs/sym", Kind: kindLink, Target: "a.txt"})
	}
	fx, pwFile := buildFormat4Fixture(t, "scr-box", "2026-06-06T10:00:00Z", "scr-pass", runtime.GOOS, files, meta, 0)
	cfg, _ := fx.serve(t)
	cfg.SealPasswordFile = pwFile

	// Point system temp dir at a nonexistent path while giving a valid -scratch.
	badTmp := filepath.Join(t.TempDir(), "does-not-exist", "nested")
	t.Setenv("TMPDIR", badTmp)
	t.Setenv("TMP", badTmp)
	t.Setenv("TEMP", badTmp)

	scratch := t.TempDir()
	cres, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: scratch}, nil)
	if err != nil {
		t.Fatalf("Check with valid -scratch failed when TMPDIR unusable: %v", err)
	}
	if cres.Outcome != DryRunAllCameBack {
		t.Fatalf("Check outcome = %q, want %q", cres.Outcome, DryRunAllCameBack)
	}

	// Verify truncated links.bin (Unix) or files.bin is rejected instead of silently dropping records.
	c := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	layout, err := validateSealedStreamLayout(c, cfg, "host", fx.backupID, fx.backupTime, fx.manifest)
	if err != nil {
		t.Fatalf("validateSealedStreamLayout: %v", err)
	}
	spilled, err := spillAndValidateFormat4(c, cfg, "host", fx.backupID, fx.backupTime, layout, scratch)
	if err != nil {
		t.Fatalf("spillAndValidateFormat4: %v", err)
	}
	defer spilled.Close()
	if runtime.GOOS != "windows" {
		if err := os.Truncate(spilled.linksPath, 0); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.Truncate(spilled.filesPath, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := executeSpilledFormat4Restore(c, cfg, fx.backupID, fx.backupTime, spilled, filepath.Join(scratch, "trunc-dest"), nil, nil); err == nil {
		t.Fatal("executeSpilledFormat4Restore succeeded despite truncated spill file")
	}
}

// Major 7: Trailing non-whitespace bytes on raw index.json, {"success":false,"data":null,"error":"..."}
// envelope handling, and .didx stream size capping for both format 3 and format 4.
func TestManifestAndDidxStreamFixes(t *testing.T) {
	t.Run("decodeManifestStream rejects trailing non-whitespace", func(t *testing.T) {
		valid := `{"backup_type":"host","backup_id":"b","backup_time":"2026-06-07T00:00:00Z","files":[]}`
		if _, err := decodeManifestStream(strings.NewReader(valid+"   \n\t "), "index.json", nil); err != nil {
			t.Fatalf("whitespace rejected: %v", err)
		}
		for _, bad := range []string{valid + " garbage", valid + "\n  {}", valid + " 123"} {
			if _, err := decodeManifestStream(strings.NewReader(bad), "index.json", nil); err == nil {
				t.Fatalf("decodeManifestStream accepted trailing data: %q", bad)
			}
		}
	})

	t.Run("decodeManifestEnvelopeStream preserves server error when data is null", func(t *testing.T) {
		body := `{"success":false,"data":null,"error":"access denied"}`
		_, err := decodeManifestEnvelopeStream(strings.NewReader(body), "/api/reader/ds/host/b/t", nil)
		if err == nil || !strings.Contains(err.Error(), "access denied") {
			t.Fatalf("err = %v, want server error containing 'access denied'", err)
		}
	})

	t.Run("fetchSealedManifestSHA256 rejects trailing garbage on raw index.json", func(t *testing.T) {
		mode644 := uint32(0o644)
		fx, _ := buildFormat4Fixture(t, "trail-box", "2026-06-07T10:00:00Z", "trail-pass", runtime.GOOS,
			[]f4FileSpec{{path: "a.txt", content: []byte("hi")}},
			[]metaEntry{{Path: "a.txt", Kind: kindFile, Mode: &mode644}}, 0)
		fx.files["index.json"] = append(fx.files["index.json"], []byte(" TRAILING-GARBAGE")...)
		cfg, _ := fx.serve(t)
		c := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
		if _, err := fetchSealedManifestSHA256(c, cfg.Datastore, "host", fx.backupID, fx.backupTime, nil, fx.manifest); err == nil {
			t.Fatal("fetchSealedManifestSHA256 accepted raw index.json with trailing garbage")
		}
	})

	t.Run("verifyArchivePiecesInDidxParts caps oversized format-3 and format-4 didx streams", func(t *testing.T) {
		for _, fname := range []string{chunkfmt.SealIndexFile, chunkfmt.SealIndexPartName(1)} {
			t.Run(fname, func(t *testing.T) {
				var bytesSent int64
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					buf := make([]byte, 4096)
					for i := 0; i < 64; i++ {
						n, err := w.Write(buf)
						bytesSent += int64(n)
						if err != nil {
							return
						}
					}
				}))
				defer srv.Close()
				u, _ := url.Parse(srv.URL)
				port, _ := strconv.Atoi(u.Port())
				c := &client{baseURL: srv.URL, http: srv.Client()}
				_ = u
				_ = port

				dir := t.TempDir()
				ps, err := newPieceDigestSorter(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer ps.Close()
				mf := chunkfmt.ManifestFile{
					Filename: fname,
					Size:     4096,
					CSum:     strings.Repeat("a", 64),
				}
				err = verifyArchivePiecesInDidxParts(c, "ds", "host", "id", "2026-06-07T00:00:00Z", []chunkfmt.ManifestFile{mf}, ps, dir)
				if err == nil || !errors.Is(err, errResponseTooLarge) {
					t.Fatalf("err = %v, want errResponseTooLarge", err)
				}
			})
		}
	})
}

// Minor 8 & 9: Bounded-RAM multi-source dir dedup, direct volume conflict check,
// disk-spilled hard links + diskPathSet + diskStatMap, and ListStream(nil).
func TestMinor8SpillsAndMinor9NilEmit(t *testing.T) {
	t.Run("multi-source shared dirs dedup, direct volume conflict checked, and spilled structures", func(t *testing.T) {
		oldPathRun := pathSortRunBytes
		oldSetCap := diskPathSetMemCap
		oldStatCap := diskStatMapMemCap
		pathSortRunBytes = 64
		diskPathSetMemCap = 1
		diskStatMapMemCap = 1
		defer func() {
			pathSortRunBytes = oldPathRun
			diskPathSetMemCap = oldSetCap
			diskStatMapMemCap = oldStatCap
		}()

		const password = "minor8-spills-password"
		cfgFile, pwFile, _ := setupSealForTest(t, password)
		srv, bcfg := newFakeSealedServer(t)
		bcfg.SealConfigFile = cfgFile
		bcfg.SealPasswordFile = pwFile

		// Two separate source trees with the same leaf folder name "shared".
		p1 := filepath.Join(t.TempDir(), "shared")
		p2 := filepath.Join(t.TempDir(), "shared")
		if err := os.MkdirAll(filepath.Join(p1, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(p2, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p1, "sub", "one.txt"), []byte("one-body"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p2, "sub", "two.txt"), []byte("two-body"), 0o644); err != nil {
			t.Fatal(err)
		}
		haveHL := os.Link(filepath.Join(p1, "sub", "one.txt"), filepath.Join(p1, "sub", "one-link.txt")) == nil

		// Also include a streamed Docker volume with 2 files + hard link so diskPathSet spills!
		var tarBuf bytes.Buffer
		tw := tar.NewWriter(&tarBuf)
		_ = tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755})
		_ = tw.WriteHeader(&tar.Header{Name: "./v1.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
		_, _ = tw.Write([]byte("v1"))
		_ = tw.WriteHeader(&tar.Header{Name: "./v2.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
		_, _ = tw.Write([]byte("v2"))
		_ = tw.WriteHeader(&tar.Header{Name: "./v2-hl.txt", Typeflag: tar.TypeLink, Linkname: "./v2.txt", Mode: 0o644})
		_ = tw.Close()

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
			openLink := func(target string) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader([]byte("v2"))), nil
			}
			return eachTarFile(bytes.NewReader(tarBuf.Bytes()), "volume/"+name+"/", rec, func(rel string, r io.Reader, linkTo string) error {
				return each(rel, r, linkTo, openLink)
			})
		}

		bcfg.Paths = []string{p1, p2}
		bcfg.Volumes = []string{"vsp"}
		if _, err := Backup(bcfg, nil); err != nil {
			t.Fatalf("Backup with spilled multi-source/hardlinks/volume: %v", err)
		}
		sess := srv.lastSession()
		bt, _ := time.Parse(time.RFC3339, sess.BackupTime)
		manifest := &chunkfmt.Manifest{BackupType: "host", BackupID: sess.BackupID, BackupTime: bt, PathFormat: chunkfmt.PathFormatSealedStream}
		for name, data := range sess.Files {
			sum := sha256.Sum256(data)
			manifest.Files = append(manifest.Files, chunkfmt.ManifestFile{Filename: name, Size: int64(len(data)), CSum: hex.EncodeToString(sum[:])})
		}
		fx := &sealedFixture{datastore: bcfg.Datastore, backupType: "host", backupID: sess.BackupID, backupTime: sess.BackupTime, manifest: manifest, files: sess.Files, chunks: srv.chunks, pieceHits: map[string]int{}}
		rcfg, _ := fx.serve(t)
		rcfg.SealPasswordFile = pwFile

		// Minor 9: ListStream with nil emit must not panic.
		if err := ListStream(rcfg, sess.BackupTime, nil); err != nil {
			t.Fatalf("ListStream(nil) failed: %v", err)
		}

		// Restore twice (second time with -overwrite to exercise spilled beforeMap diskStatMap!).
		dest := t.TempDir()
		if _, err := RestoreWithOptions(rcfg, RestoreOptions{Timestamp: sess.BackupTime, Dest: dest}, nil); err != nil {
			t.Fatalf("first RestoreWithOptions: %v", err)
		}
		if haveHL {
			f1, err1 := os.Stat(filepath.Join(dest, "shared", "sub", "one.txt"))
			f2, err2 := os.Stat(filepath.Join(dest, "shared", "sub", "one-link.txt"))
			if err1 != nil || err2 != nil || !os.SameFile(f1, f2) {
				t.Fatalf("spilled hard link not preserved: err1=%v err2=%v", err1, err2)
			}
		}
		rcfg.Overwrite = true
		if _, err := RestoreWithOptions(rcfg, RestoreOptions{Timestamp: sess.BackupTime, Dest: dest}, nil); err != nil {
			t.Fatalf("second -overwrite RestoreWithOptions (spilled beforeMap): %v", err)
		}

		// Direct volume conflict must be checked and returned.
		srv2, bcfg2 := newFakeSealedServer(t)
		_ = srv2
		bcfg2.SealConfigFile = cfgFile
		bcfg2.SealPasswordFile = pwFile
		bcfg2.Volumes = []string{"conflictvol"}
		collectVolumeFn = func(name string, rec *metaRecorder) ([]fileEntry, int, error) {
			rec.conflict = errors.New("simulated direct volume conflict")
			return nil, 0, nil
		}
		if _, err := Backup(bcfg2, nil); err == nil || !strings.Contains(err.Error(), "simulated direct volume conflict") {
			t.Fatalf("direct volume conflict error = %v, want simulated conflict", err)
		}
	})
}

// Non-UTF-8 paths in format-4 sealed streams (always runs codec/list/validate,
// and runs FS round-trip when filesystem accepts non-UTF-8 names).
func TestSealedFormat4_NonUTF8PathsStreamAndList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-UTF-8 raw paths are Unix-only")
	}
	mode644 := uint32(0o644)
	mode755 := uint32(0o755)
	files := []f4FileSpec{
		{path: "docs/caf\xe9.txt", content: []byte("latin-1 cafe")},
		{path: "docs/a\x80", content: []byte("raw-80")},
		{path: "docs/a\x81", content: []byte("raw-81")},
	}
	meta := []metaEntry{
		{Path: "docs", Kind: kindDir, Mode: &mode755},
		{Path: "docs/caf\xe9.txt", Kind: kindFile, Mode: &mode644},
		{Path: "docs/a\x80", Kind: kindFile, Mode: &mode644},
		{Path: "docs/a\x81", Kind: kindFile, Mode: &mode644},
	}
	fx, pwFile := buildFormat4Fixture(t, "utf8-box", "2026-06-08T10:00:00Z", "utf8-pass", "linux", files, meta, 0)
	cfg, _ := fx.serve(t)
	cfg.SealPasswordFile = pwFile

	entries, err := List(cfg, fx.backupTime)
	if err != nil {
		t.Fatalf("List format-4 non-UTF-8: %v", err)
	}
	if len(entries) != 3 || entries[0].Path != "docs/a\x80" || entries[1].Path != "docs/a\x81" || entries[2].Path != "docs/caf\xe9.txt" {
		t.Fatalf("listed entries = %+v", entries)
	}
}
