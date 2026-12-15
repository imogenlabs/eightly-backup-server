package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// sealedFixture holds a hand-built sealed snapshot served purely from memory
// (never creating backslash filenames on disk, so tests pass on Windows too).
type sealedFixture struct {
	datastore  string
	backupType string
	backupID   string
	backupTime string
	password   string
	salt       [32]byte
	key        chunkfmt.SealKey
	header     []byte
	parts      [][]byte
	didx       []byte
	manifest   *chunkfmt.Manifest
	rawIndex   []byte
	files      map[string][]byte // filename -> bytes
	chunks     map[string][]byte // piece id -> sealed piece bytes
	pieceHits  map[string]int
}

type fixtureFileSpec struct {
	path    string
	content []byte
	mode    uint32
	hardOf  string
}

type fixtureTreeSpec struct {
	dirs  map[string]uint32
	files []fixtureFileSpec
	links map[string]string
}

// unixModeOnly records a Unix mode the way a real backup does: a backup made on
// Windows (the fixture claims runtime.GOOS) carries no Unix permissions.
func unixModeOnly(m uint32) *uint32 {
	if runtime.GOOS == "windows" {
		return nil
	}
	return &m
}

func buildSealedFixture(t *testing.T, backupID, backupTime, password string, spec fixtureTreeSpec, pieceSize int) *sealedFixture {
	t.Helper()
	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	k, err := chunkfmt.DeriveSealKey(password, salt[:], 600_000)
	if err != nil {
		t.Fatal(err)
	}
	if pieceSize <= 0 {
		pieceSize = 64
	}

	// Pack file contents back to back into one stream, then cut into pieces.
	var stream bytes.Buffer
	var archiveFiles []sealedFile
	var metaEntries []metaEntry

	dirPaths := make([]string, 0, len(spec.dirs))
	for d := range spec.dirs {
		dirPaths = append(dirPaths, d)
	}
	sort.Strings(dirPaths)
	for _, d := range dirPaths {
		m := spec.dirs[d]
		metaEntries = append(metaEntries, metaEntry{
			Path:  d,
			Kind:  kindDir,
			Mode:  unixModeOnly(m),
			MTime: time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC).UnixNano(),
		})
	}

	for _, f := range spec.files {
		sum := sha256.Sum256(f.content)
		archiveFiles = append(archiveFiles, sealedFile{
			Path:   f.path,
			Size:   int64(len(f.content)),
			SHA256: hex.EncodeToString(sum[:]),
		})
		stream.Write(f.content)
		m := f.mode
		if m == 0 {
			m = 0o644
		}
		metaEntries = append(metaEntries, metaEntry{
			Path:  f.path,
			Kind:  kindFile,
			Mode:  unixModeOnly(m),
			MTime: time.Date(2026, 5, 1, 11, 0, 0, 0, time.UTC).UnixNano(),
			Hard:  f.hardOf,
		})
	}

	linkPaths := make([]string, 0, len(spec.links))
	for lp := range spec.links {
		linkPaths = append(linkPaths, lp)
	}
	sort.Strings(linkPaths)
	for _, lp := range linkPaths {
		metaEntries = append(metaEntries, metaEntry{
			Path:   lp,
			Kind:   kindLink,
			Target: spec.links[lp],
		})
	}

	raw := stream.Bytes()
	var archivePieces []sealedPiece
	chunks := map[string][]byte{}
	uniqueIDs := map[string]int64{}
	for off := 0; off < len(raw); off += pieceSize {
		end := off + pieceSize
		if end > len(raw) {
			end = len(raw)
		}
		plain := raw[off:end]
		id, sealed, err := chunkfmt.SealPiece(k, plain)
		if err != nil {
			t.Fatal(err)
		}
		archivePieces = append(archivePieces, sealedPiece{ID: id, Size: int64(len(plain))})
		chunks[id] = sealed
		uniqueIDs[id] = int64(len(sealed))
	}

	return finishSealedFixture(t, k, salt, password, backupID, backupTime, &sealedArchive{
		Version:    1,
		GOOS:       runtime.GOOS,
		BackupType: "host",
		BackupID:   backupID,
		BackupTime: backupTime,
		Pieces:     archivePieces,
		Files:      archiveFiles,
		Meta: sealedMeta{
			Header:  metaHeader{V: metaVersion, OS: runtime.GOOS},
			Entries: metaEntries,
		},
	}, chunks, uniqueIDs)
}

func finishSealedFixture(t *testing.T, k chunkfmt.SealKey, salt [32]byte, password, backupID, backupTime string, arch *sealedArchive, chunks map[string][]byte, uniqueIDs map[string]int64) *sealedFixture {
	t.Helper()
	archBytes, err := encodeSealedArchive(arch)
	if err != nil {
		t.Fatal(err)
	}
	hdrBytes, parts, err := chunkfmt.SealArchive(k, salt[:], 600_000, archBytes)
	if err != nil {
		t.Fatal(err)
	}

	sortedIDs := make([]string, 0, len(uniqueIDs))
	for id := range uniqueIDs {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)
	var didxEntries []chunkfmt.DynamicEntry
	var cum uint64
	for _, id := range sortedIDs {
		b, err := hex.DecodeString(id)
		if err != nil {
			t.Fatal(err)
		}
		var dig [32]byte
		copy(dig[:], b)
		cum += uint64(uniqueIDs[id])
		didxEntries = append(didxEntries, chunkfmt.DynamicEntry{EndOffset: cum, Digest: dig})
	}
	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, didxEntries); err != nil {
		t.Fatal(err)
	}

	files := map[string][]byte{
		chunkfmt.SealHeaderFile: hdrBytes,
		chunkfmt.SealIndexFile:  didxBuf.Bytes(),
	}
	for i, p := range parts {
		files[chunkfmt.SealArchivePartName(i+1)] = p
	}

	bt, err := time.Parse(time.RFC3339, backupTime)
	if err != nil {
		t.Fatal(err)
	}
	mf := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   backupID,
		BackupTime: bt,
		CreatedAt:  bt,
		ChunkCount: int64(len(sortedIDs)),
		Encrypted:  true,
		PathFormat: chunkfmt.PathFormatSealed,
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data := files[name]
		sum := sha256.Sum256(data)
		mf.Files = append(mf.Files, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		})
		mf.TotalSize += int64(len(data))
	}
	rawIndex, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	files["index.json"] = rawIndex

	return &sealedFixture{
		datastore:  "main",
		backupType: "host",
		backupID:   backupID,
		backupTime: backupTime,
		password:   password,
		salt:       salt,
		key:        k,
		header:     hdrBytes,
		parts:      parts,
		didx:       didxBuf.Bytes(),
		manifest:   mf,
		rawIndex:   rawIndex,
		files:      files,
		chunks:     chunks,
		pieceHits:  map[string]int{},
	}
}

func (f *sealedFixture) serve(t *testing.T) (Config, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+f.datastore+"/")
		if strings.HasPrefix(rest, "chunk/") {
			dig := strings.TrimPrefix(rest, "chunk/")
			data, ok := f.chunks[dig]
			if !ok {
				http.Error(w, "chunk not found", http.StatusNotFound)
				return
			}
			f.pieceHits[dig]++
			w.Write(data)
			return
		}
		prefix := f.backupType + "/" + f.backupID
		if rest == prefix {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    []map[string]string{{"timestamp": f.backupTime}},
			})
			return
		}
		snapPrefix := prefix + "/" + f.backupTime
		if rest == snapPrefix {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    f.manifest,
			})
			return
		}
		if strings.HasPrefix(rest, snapPrefix+"/") {
			name := strings.TrimPrefix(rest, snapPrefix+"/")
			data, ok := f.files[name]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Write(data)
			return
		}
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	orig := newRestoreClient
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		return &client{baseURL: srv.URL, token: token, http: srv.Client()}
	}
	t.Cleanup(func() { newRestoreClient = orig })

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	return Config{
		Host:         u.Hostname(),
		Port:         port,
		Datastore:    f.datastore,
		BackupID:     f.backupID,
		AllowPrivate: true,
	}, srv
}

func writePasswordFile(t *testing.T, pw string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(p, []byte(pw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeRecoveryKeyFile(t *testing.T, k chunkfmt.SealKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "seal-recovery.txt")
	if err := os.WriteFile(p, []byte(chunkfmt.FormatSealRecoveryKey(k)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSealedRestore_PasswordAndRecoveryKeyFullTree(t *testing.T) {
	sharedContent := []byte("shared hard-linked file contents across pieces!")
	bigContent := bytes.Repeat([]byte("0123456789abcdef"), 20) // 320 bytes > 64-byte pieces
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{
			"docs":     0o700,
			"docs/sub": 0o750,
		},
		files: []fixtureFileSpec{
			{path: "docs/a.txt", content: sharedContent, mode: 0o640},
			{path: "docs/hard.txt", content: sharedContent, mode: 0o640, hardOf: "docs/a.txt"},
			{path: "docs/sub/big.bin", content: bigContent, mode: 0o600},
			{path: "empty.txt", content: nil, mode: 0o644},
		},
		links: map[string]string{
			"docs/link": "a.txt",
		},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "correct-horse-battery-staple", spec, 64)
	baseCfg, _ := fix.serve(t)

	modes := []struct {
		name  string
		setup func(c *Config)
	}{
		{
			name: "password file",
			setup: func(c *Config) {
				c.SealPasswordFile = writePasswordFile(t, fix.password)
			},
		},
		{
			name: "recovery key",
			setup: func(c *Config) {
				c.SealRecoveryKeyFile = writeRecoveryKeyFile(t, fix.key)
			},
		},
	}

	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			cfg := baseCfg
			m.setup(&cfg)
			dest := filepath.Join(t.TempDir(), "out")
			res, err := Restore(cfg, "", dest, nil)
			if err != nil {
				t.Fatalf("Restore: %v", err)
			}
			if res.Files != 4 {
				t.Errorf("Files = %d, want 4", res.Files)
			}
			if res.HardLinks != 1 {
				t.Errorf("HardLinks = %d, want 1", res.HardLinks)
			}
			if runtime.GOOS != "windows" && res.Links != 1 {
				t.Errorf("Links = %d, want 1", res.Links)
			}
			if res.Folders != 2 {
				t.Errorf("Folders = %d, want 2", res.Folders)
			}
			if !res.Verified || !res.HasMetadata {
				t.Errorf("Verified=%v HasMetadata=%v, want both true", res.Verified, res.HasMetadata)
			}
			if runtime.GOOS != "windows" && res.LeftOffTotal() != 0 {
				t.Errorf("LeftOffTotal = %d (%+v), want 0", res.LeftOffTotal(), res.LeftOff)
			}

			gotA, err := os.ReadFile(filepath.Join(dest, "docs", "a.txt"))
			if err != nil || !bytes.Equal(gotA, sharedContent) {
				t.Fatalf("docs/a.txt = %q %v", gotA, err)
			}
			gotBig, err := os.ReadFile(filepath.Join(dest, "docs", "sub", "big.bin"))
			if err != nil || !bytes.Equal(gotBig, bigContent) {
				t.Fatalf("docs/sub/big.bin mismatch: len=%d err=%v", len(gotBig), err)
			}
			gotEmpty, err := os.ReadFile(filepath.Join(dest, "empty.txt"))
			if err != nil || len(gotEmpty) != 0 {
				t.Fatalf("empty.txt = %q %v", gotEmpty, err)
			}

			fiA, err := os.Lstat(filepath.Join(dest, "docs", "a.txt"))
			if err != nil {
				t.Fatal(err)
			}
			fiHard, err := os.Lstat(filepath.Join(dest, "docs", "hard.txt"))
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(fiA, fiHard) {
				t.Error("docs/hard.txt is not a hard link to docs/a.txt")
			}

			if runtime.GOOS != "windows" {
				if fiA.Mode().Perm() != 0o640 {
					t.Errorf("docs/a.txt mode = %o, want 0640", fiA.Mode().Perm())
				}
				fiDir, err := os.Lstat(filepath.Join(dest, "docs"))
				if err != nil {
					t.Fatal(err)
				}
				if fiDir.Mode().Perm() != 0o700 {
					t.Errorf("docs mode = %o, want 0700", fiDir.Mode().Perm())
				}
				target, err := os.Readlink(filepath.Join(dest, "docs", "link"))
				if err != nil || target != "a.txt" {
					t.Errorf("docs/link = %q %v, want a.txt", target, err)
				}
			}
		})
	}
}

func TestSealedRestore_WrongKeyAndMissingKeyLeaveDestUntouched(t *testing.T) {
	spec := fixtureTreeSpec{
		files: []fixtureFileSpec{{path: "hello.txt", content: []byte("secret"), mode: 0o600}},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "right-password-1234", spec, 64)
	baseCfg, _ := fix.serve(t)

	var wrongKey chunkfmt.SealKey
	wrongKey[0] = 0xAA

	cases := []struct {
		name         string
		setup        func(*Config)
		wantErr      string
		wantSentinel error
	}{
		{
			name: "wrong password",
			setup: func(c *Config) {
				c.SealPasswordFile = writePasswordFile(t, "wrong-password-9999")
			},
			wantErr: "the password or recovery key does not open this backup",
		},
		{
			name: "wrong recovery key",
			setup: func(c *Config) {
				c.SealRecoveryKeyFile = writeRecoveryKeyFile(t, wrongKey)
			},
			wantErr: "the password or recovery key does not open this backup",
		},
		{
			name:         "no key source",
			setup:        func(c *Config) {},
			wantSentinel: ErrSealKeyRequired,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EBS_SEAL_PASSWORD", "")
			cfg := baseCfg
			tc.setup(&cfg)

			// 1. Existing empty directory stays empty.
			emptyDest := t.TempDir()
			_, err := Restore(cfg, "", emptyDest, nil)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %q, want substring %q", err.Error(), tc.wantErr)
			}
			if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
				t.Errorf("err = %v, want errors.Is(_, %v)", err, tc.wantSentinel)
			}
			entries, _ := os.ReadDir(emptyDest)
			if len(entries) != 0 {
				t.Errorf("empty dest modified: %v", entries)
			}

			// 2. Missing directory stays missing.
			missingDest := filepath.Join(t.TempDir(), "does-not-exist")
			_, err = Restore(cfg, "", missingDest, nil)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if _, serr := os.Stat(missingDest); !os.IsNotExist(serr) {
				t.Errorf("missing dest was created: stat err = %v", serr)
			}
		})
	}
}

func TestSealedRestore_DowngradeRules(t *testing.T) {
	spec := fixtureTreeSpec{
		files: []fixtureFileSpec{{path: "a.txt", content: []byte("hello"), mode: 0o644}},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "good-password-1234", spec, 64)

	t.Run("key source refuses format 0 and 2 relabelled backup", func(t *testing.T) {
		for _, pf := range []int{0, chunkfmt.PathFormatEscaped} {
			f2 := *fix
			mCopy := *fix.manifest
			mCopy.PathFormat = pf
			mCopy.Files = []chunkfmt.ManifestFile{{Filename: "fake.txt.didx", Size: 40, CSum: ""}}
			f2.manifest = &mCopy
			cfg, _ := f2.serve(t)
			cfg.SealPasswordFile = writePasswordFile(t, fix.password)

			dest := filepath.Join(t.TempDir(), "out")
			if _, err := Restore(cfg, "", dest, nil); err == nil {
				t.Errorf("path_format=%d accepted with key source", pf)
			}
			if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
				t.Errorf("dest created on refused downgrade (pf=%d)", pf)
			}
		}
	})

	t.Run("any agent refuses sealed layout names under non-sealed path_format", func(t *testing.T) {
		t.Setenv("EBS_SEAL_PASSWORD", "")
		for _, layoutFile := range []string{chunkfmt.SealHeaderFile, "seal-archive-0001.blob", chunkfmt.SealIndexFile} {
			for _, pf := range []int{0, chunkfmt.PathFormatEscaped} {
				f2 := *fix
				mCopy := *fix.manifest
				mCopy.PathFormat = pf
				mCopy.Files = []chunkfmt.ManifestFile{
					{Filename: layoutFile, Size: 10},
					{Filename: "fake.txt.didx", Size: 40},
				}
				f2.manifest = &mCopy
				cfg, _ := f2.serve(t) // NO key source!

				dest := filepath.Join(t.TempDir(), "out")
				if _, err := Restore(cfg, "", dest, nil); err == nil {
					t.Errorf("pf=%d with %q accepted without key source", pf, layoutFile)
				}
				if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
					t.Errorf("dest created when manifest had %q under pf=%d", layoutFile, pf)
				}
			}
		}
	})

	t.Run("format 3 manifest with unexpected extra file refused", func(t *testing.T) {
		f2 := *fix
		mCopy := *fix.manifest
		mCopy.Files = append(append([]chunkfmt.ManifestFile(nil), fix.manifest.Files...), chunkfmt.ManifestFile{
			Filename: "sneaky.didx", Size: 10,
		})
		f2.manifest = &mCopy
		cfg, _ := f2.serve(t)
		cfg.SealPasswordFile = writePasswordFile(t, fix.password)
		dest := filepath.Join(t.TempDir(), "out")
		if _, err := Restore(cfg, "", dest, nil); err == nil {
			t.Fatal("expected refusal for extra file in format-3 manifest")
		}
		if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
			t.Error("dest was created")
		}
	})
}

func TestSealedRestore_TamperedArchivesAndPieces(t *testing.T) {
	pw := "tamper-test-password-123"
	var salt [32]byte
	salt[0] = 9
	k, err := chunkfmt.DeriveSealKey(pw, salt[:], 600_000)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("tamper test content bytes")
	sum := sha256.Sum256(content)
	goodHex := hex.EncodeToString(sum[:])
	pid, sealedBytes, err := chunkfmt.SealPiece(k, content)
	if err != nil {
		t.Fatal(err)
	}
	m644 := uint32(0o644)

	t.Run("escape path refused before writing", func(t *testing.T) {
		arch := &sealedArchive{
			Version: 1, GOOS: runtime.GOOS, BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
			Pieces: []sealedPiece{{ID: pid, Size: int64(len(content))}},
			Files:  []sealedFile{{Path: "../escape", Size: int64(len(content)), SHA256: goodHex}},
			Meta:   sealedMeta{Header: metaHeader{V: metaVersion, OS: runtime.GOOS}},
		}
		fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{pid: sealedBytes}, map[string]int64{pid: int64(len(sealedBytes))})
		cfg, _ := fix.serve(t)
		cfg.SealPasswordFile = writePasswordFile(t, pw)
		dest := filepath.Join(t.TempDir(), "out")
		if _, err := Restore(cfg, "", dest, nil); err == nil {
			t.Fatal("expected refusal for ../escape")
		}
		if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
			t.Error("dest created for ../escape")
		}
	})

	t.Run("duplicate path refused before writing", func(t *testing.T) {
		pid2, sealed2, _ := chunkfmt.SealPiece(k, append(append([]byte(nil), content...), content...))
		arch := &sealedArchive{
			Version: 1, GOOS: runtime.GOOS, BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
			Pieces: []sealedPiece{{ID: pid2, Size: int64(2 * len(content))}},
			Files: []sealedFile{
				{Path: "dup.txt", Size: int64(len(content)), SHA256: goodHex},
				{Path: "dup.txt", Size: int64(len(content)), SHA256: goodHex},
			},
			Meta: sealedMeta{Header: metaHeader{V: metaVersion, OS: runtime.GOOS}},
		}
		fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{pid2: sealed2}, map[string]int64{pid2: int64(len(sealed2))})
		cfg, _ := fix.serve(t)
		cfg.SealPasswordFile = writePasswordFile(t, pw)
		dest := filepath.Join(t.TempDir(), "out")
		if _, err := Restore(cfg, "", dest, nil); err == nil {
			t.Fatal("expected refusal for duplicate path")
		}
		if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
			t.Error("dest created for duplicate path")
		}
	})

	t.Run("piece id missing from piece list refused before writing", func(t *testing.T) {
		arch := &sealedArchive{
			Version: 1, GOOS: runtime.GOOS, BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
			Pieces: []sealedPiece{{ID: pid, Size: int64(len(content))}},
			Files:  []sealedFile{{Path: "ok.txt", Size: int64(len(content)), SHA256: goodHex}},
			Meta: sealedMeta{
				Header:  metaHeader{V: metaVersion, OS: runtime.GOOS},
				Entries: []metaEntry{{Path: "ok.txt", Kind: kindFile, Mode: &m644}},
			},
		}
		// Empty uniqueIDs -> seal\pieces.didx does NOT contain pid!
		fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{pid: sealedBytes}, map[string]int64{})
		cfg, _ := fix.serve(t)
		cfg.SealPasswordFile = writePasswordFile(t, pw)
		dest := filepath.Join(t.TempDir(), "out")
		if _, err := Restore(cfg, "", dest, nil); err == nil {
			t.Fatal("expected refusal when piece id is not in seal\\pieces.didx")
		}
		if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
			t.Error("dest created when piece id missing from piece list")
		}
	})

	t.Run("piece opened length differs from archive fails", func(t *testing.T) {
		// Seal shorter plaintext, record a different size in archive (matching file size so archive decode passes).
		shortPlain := []byte("short")
		shortID, shortSealed, _ := chunkfmt.SealPiece(k, shortPlain)
		arch := &sealedArchive{
			Version: 1, GOOS: runtime.GOOS, BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
			Pieces: []sealedPiece{{ID: shortID, Size: 100}},
			Files:  []sealedFile{{Path: "badlen.txt", Size: 100, SHA256: goodHex}},
			Meta: sealedMeta{
				Header:  metaHeader{V: metaVersion, OS: runtime.GOOS},
				Entries: []metaEntry{{Path: "badlen.txt", Kind: kindFile, Mode: &m644}},
			},
		}
		fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{shortID: shortSealed}, map[string]int64{shortID: int64(len(shortSealed))})
		cfg, _ := fix.serve(t)
		cfg.SealPasswordFile = writePasswordFile(t, pw)
		dest := t.TempDir()
		if _, err := Restore(cfg, "", dest, nil); err == nil {
			t.Fatal("expected failure when opened piece length differs")
		}
		if _, serr := os.Stat(filepath.Join(dest, "badlen.txt")); !os.IsNotExist(serr) {
			t.Error("badlen.txt should not have been published")
		}
	})

	t.Run("file SHA-256 mismatch fails without publishing file", func(t *testing.T) {
		badHash := strings.Repeat("a", 64)
		arch := &sealedArchive{
			Version: 1, GOOS: runtime.GOOS, BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
			Pieces: []sealedPiece{{ID: pid, Size: int64(len(content))}},
			Files:  []sealedFile{{Path: "badhash.txt", Size: int64(len(content)), SHA256: badHash}},
			Meta: sealedMeta{
				Header:  metaHeader{V: metaVersion, OS: runtime.GOOS},
				Entries: []metaEntry{{Path: "badhash.txt", Kind: kindFile, Mode: &m644}},
			},
		}
		fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{pid: sealedBytes}, map[string]int64{pid: int64(len(sealedBytes))})
		cfg, _ := fix.serve(t)
		cfg.SealPasswordFile = writePasswordFile(t, pw)
		dest := t.TempDir()
		if _, err := Restore(cfg, "", dest, nil); err == nil {
			t.Fatal("expected failure for file SHA-256 mismatch")
		}
		if _, serr := os.Stat(filepath.Join(dest, "badhash.txt")); !os.IsNotExist(serr) {
			t.Error("badhash.txt should not have been published")
		}
	})
}

func TestSealedRestore_PathFilter(t *testing.T) {
	shared := []byte("hardlink content")
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{
			"docs":     0o700,
			"docs/sub": 0o755,
			"other":    0o755,
		},
		files: []fixtureFileSpec{
			{path: "docs/a.txt", content: shared, mode: 0o644},
			{path: "docs/hard.txt", content: shared, mode: 0o644, hardOf: "docs/a.txt"},
			{path: "docs/sub/b.txt", content: []byte("nested-b"), mode: 0o644},
			{path: "other/c.txt", content: []byte("other-c"), mode: 0o644},
		},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "filter-password-1234", spec, 32)
	cfg, _ := fix.serve(t)
	cfg.SealPasswordFile = writePasswordFile(t, fix.password)

	t.Run("single file and folder", func(t *testing.T) {
		dest := t.TempDir()
		res, err := RestoreWithOptions(cfg, RestoreOptions{
			Dest:  dest,
			Paths: []string{"docs/sub", "other/c.txt"},
		}, nil)
		if err != nil {
			t.Fatalf("RestoreWithOptions: %v", err)
		}
		if res.Files != 2 {
			t.Errorf("Files = %d, want 2", res.Files)
		}
		if got, err := os.ReadFile(filepath.Join(dest, "docs", "sub", "b.txt")); err != nil || string(got) != "nested-b" {
			t.Errorf("docs/sub/b.txt = %q %v", got, err)
		}
		if got, err := os.ReadFile(filepath.Join(dest, "other", "c.txt")); err != nil || string(got) != "other-c" {
			t.Errorf("other/c.txt = %q %v", got, err)
		}
		if _, err := os.Stat(filepath.Join(dest, "docs", "a.txt")); !os.IsNotExist(err) {
			t.Error("docs/a.txt should not have been restored")
		}
	})

	t.Run("hard-link follower alone restores its contents", func(t *testing.T) {
		dest := t.TempDir()
		res, err := RestoreWithOptions(cfg, RestoreOptions{
			Dest:  dest,
			Paths: []string{"docs/hard.txt"},
		}, nil)
		if err != nil {
			t.Fatalf("RestoreWithOptions(follower): %v", err)
		}
		if res.Files != 1 {
			t.Errorf("Files = %d, want 1", res.Files)
		}
		if got, err := os.ReadFile(filepath.Join(dest, "docs", "hard.txt")); err != nil || !bytes.Equal(got, shared) {
			t.Errorf("docs/hard.txt = %q %v", got, err)
		}
		if _, err := os.Stat(filepath.Join(dest, "docs", "a.txt")); !os.IsNotExist(err) {
			t.Error("docs/a.txt should not have been restored")
		}
	})

	t.Run("unmatched path returns error", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		if _, err := RestoreWithOptions(cfg, RestoreOptions{
			Dest:  dest,
			Paths: []string{"no/such/file.txt"},
		}, nil); err == nil {
			t.Fatal("expected error for unmatched -path")
		}
		if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
			t.Error("dest was created for unmatched -path")
		}
	})
}

func TestUnsealedRestore_SealArchivePrefixedFilenames(t *testing.T) {
	t.Setenv("EBS_SEAL_PASSWORD", "")
	want := map[string]string{
		"seal-archive-notes.txt": "ordinary notes file",
		"seal.blob.txt":          "ordinary file named seal.blob.txt",
		"seal-archive-0001.blob": "ordinary file named like an archive part",
	}
	b := metaBackup{
		files: want,
		meta: []metaEntry{
			{Path: "seal-archive-notes.txt", Kind: kindFile, Mode: unixModeOnly(0o644)},
			{Path: "seal.blob.txt", Kind: kindFile, Mode: unixModeOnly(0o644)},
			{Path: "seal-archive-0001.blob", Kind: kindFile, Mode: unixModeOnly(0o644)},
		},
	}
	cfg := newRestoreTest(t, b.server(t))
	dest := t.TempDir()

	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err != nil {
		t.Fatalf("Restore unsealed backup with seal-archive-* filename: %v", err)
	}
	if res.Files != len(want) {
		t.Fatalf("res.Files = %d, want %d", res.Files, len(want))
	}
	for name, body := range want {
		got, err := os.ReadFile(filepath.Join(dest, name))
		if err != nil {
			t.Fatalf("read restored %s: %v", name, err)
		}
		if string(got) != body {
			t.Errorf("%s = %q, want %q", name, got, body)
		}
	}

	// List must treat this as an ordinary unsealed backup, not a downgraded sealed one.
	_, err = List(cfg, "2026-01-01T00:00:00Z")
	if err == nil || !strings.Contains(err.Error(), "dashboard's file list") {
		t.Fatalf("List err = %v, want ordinary unsealed message pointing to dashboard's file list", err)
	}
}

func TestSealedRestore_PathFilterHardLinkChain(t *testing.T) {
	shared := []byte("chained hardlink content")
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{"docs": 0o755},
		files: []fixtureFileSpec{
			{path: "docs/A", content: shared, mode: 0o644},
			{path: "docs/B", content: shared, mode: 0o644, hardOf: "docs/A"},
			{path: "docs/C", content: shared, mode: 0o644, hardOf: "docs/B"},
		},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "chain-filter-password-123", spec, 32)
	cfg, _ := fix.serve(t)
	cfg.SealPasswordFile = writePasswordFile(t, fix.password)

	dest := t.TempDir()
	res, err := RestoreWithOptions(cfg, RestoreOptions{
		Dest:  dest,
		Paths: []string{"docs/A", "docs/C"},
	}, nil)
	if err != nil {
		t.Fatalf("RestoreWithOptions(A, C): %v", err)
	}
	if res.Files != 2 {
		t.Fatalf("Files = %d, want 2", res.Files)
	}
	if _, err := os.Stat(filepath.Join(dest, "docs", "B")); !os.IsNotExist(err) {
		t.Fatalf("docs/B should not have been restored (stat err = %v)", err)
	}
	for _, name := range []string{"A", "C"} {
		got, err := os.ReadFile(filepath.Join(dest, "docs", name))
		if err != nil || !bytes.Equal(got, shared) {
			t.Fatalf("docs/%s = %q, %v; want %q", name, got, err, shared)
		}
	}
	if runtime.GOOS != "windows" {
		fiA, err := os.Lstat(filepath.Join(dest, "docs", "A"))
		if err != nil {
			t.Fatal(err)
		}
		fiC, err := os.Lstat(filepath.Join(dest, "docs", "C"))
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(fiA, fiC) || res.HardLinks != 1 {
			t.Fatalf("expected docs/C to be hard-linked to docs/A (SameFile=%v, HardLinks=%d)", os.SameFile(fiA, fiC), res.HardLinks)
		}
	}
}
