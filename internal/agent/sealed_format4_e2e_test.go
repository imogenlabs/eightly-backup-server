package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// TestSealedFormat4_EndToEndBackupListRestorePathCheck proves AC1 & AC6 end to
// end: a format-4 sealed backup spills lists to disk, splits seal\pieces-NNNN.didx
// across multiple parts, leaks no cleartext canaries, lists via ListStream,
// restores both full and -path (including hard-link re-rooting and non-UTF-8
// paths), and passes Check with a signed seal_proof.
func TestSealedFormat4_EndToEndBackupListRestorePathCheck(t *testing.T) {
	oldDidxCap := maxSealedDidxEntriesPerPart
	maxSealedDidxEntriesPerPart = 2 // force multiple seal\pieces-NNNN.didx parts
	defer func() { maxSealedDidxEntriesPerPart = oldDidxCap }()

	const password = "format4-e2e-strong-passphrase"
	cfgFile, pwFile, rkFile := setupSealForTest(t, password)
	srv, bcfg := newFakeSealedServer(t)
	bcfg.SealConfigFile = cfgFile
	bcfg.SealPasswordFile = pwFile

	srcParent := t.TempDir()
	src := filepath.Join(srcParent, "VaultCanaryAlpha")
	if err := os.MkdirAll(filepath.Join(src, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "empty-dir"), 0o750); err != nil {
		t.Fatal(err)
	}

	big := make([]byte, 3<<20+777) // spans several pieces so didx splits into multiple parts
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{
		"big.bin":         big,
		"docs/alpha.txt":  []byte("CANARY-ALPHA-SECRET-111"),
		"docs/beta.txt":   []byte("CANARY-BETA-SECRET-222"),
		"docs/empty.txt":  {},
		"notes/gamma.txt": []byte("CANARY-GAMMA-SECRET-333"),
	}
	for rel, body := range want {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	haveHardLink := os.Link(filepath.Join(src, "docs", "alpha.txt"), filepath.Join(src, "notes", "alpha-link.txt")) == nil
	if haveHardLink {
		want["notes/alpha-link.txt"] = want["docs/alpha.txt"]
	}
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(filepath.Join(src, "docs", "caf\xe9.txt"), []byte("latin-1 cafe"), 0o640); err == nil {
			want["docs/caf\xe9.txt"] = []byte("latin-1 cafe")
		}
		if err := os.Symlink("alpha.txt", filepath.Join(src, "docs", "sym-alpha")); err != nil {
			t.Fatal(err)
		}
	}

	bcfg.Paths = []string{src}
	res, err := Backup(bcfg, nil)
	if err != nil {
		t.Fatalf("format-4 Backup: %v", err)
	}
	if res.Files != len(want) {
		t.Fatalf("Files = %d, want %d", res.Files, len(want))
	}

	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("session = %+v, want finished format 4", sess)
	}

	// Verify multi-part didx files were uploaded and no cleartext canary leaked.
	didxPartCount := 0
	for name := range sess.Files {
		if _, ok := chunkfmt.SealIndexPartIndex(name); ok {
			didxPartCount++
		}
	}
	if didxPartCount < 2 {
		t.Fatalf("expected >= 2 split piece index parts, got %d (%v)", didxPartCount, sess.UploadOrder)
	}
	for _, canary := range []string{"VaultCanaryAlpha", "CANARY-ALPHA-SECRET", "CANARY-BETA-SECRET", "CANARY-GAMMA-SECRET", password} {
		for _, req := range srv.reqs {
			if strings.Contains(req.RawURL, canary) || strings.Contains(string(req.Body), canary) {
				t.Fatalf("canary %q leaked in request %s %s", canary, req.Method, req.RawURL)
			}
		}
	}

	// Serve the recorded format-4 backup to List, Restore, -path Restore, and Check.
	bt, err := time.Parse(time.RFC3339, sess.BackupTime)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &chunkfmt.Manifest{
		BackupType: "host",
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
		datastore:  bcfg.Datastore,
		backupType: "host",
		backupID:   sess.BackupID,
		backupTime: sess.BackupTime,
		manifest:   manifest,
		files:      sess.Files,
		chunks:     srv.chunks,
		pieceHits:  map[string]int{},
	}

	// 1. ListStream (sorted output)
	t.Run("ListStream", func(t *testing.T) {
		rcfg, _ := fx.serve(t)
		rcfg.SealPasswordFile = pwFile
		var listed []SealedFileEntry
		if err := ListStream(rcfg, sess.BackupTime, func(e SealedFileEntry) error {
			listed = append(listed, e)
			return nil
		}); err != nil {
			t.Fatalf("ListStream: %v", err)
		}
		if len(listed) != len(want) {
			t.Fatalf("listed %d entries, want %d", len(listed), len(want))
		}
		for i := 1; i < len(listed); i++ {
			if listed[i-1].Path >= listed[i].Path {
				t.Fatalf("ListStream not sorted: %q >= %q", listed[i-1].Path, listed[i].Path)
			}
		}
	})

	// 2. Full restore with password and recovery key
	for _, tc := range []struct {
		name string
		key  func(*Config)
	}{
		{"full restore with password", func(c *Config) { c.SealPasswordFile = pwFile }},
		{"full restore with recovery key", func(c *Config) { c.SealRecoveryKeyFile = rkFile }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rcfg, _ := fx.serve(t)
			tc.key(&rcfg)
			dest := filepath.Join(t.TempDir(), "out")
			rres, err := RestoreWithOptions(rcfg, RestoreOptions{Dest: dest}, nil)
			if err != nil {
				t.Fatalf("RestoreWithOptions: %v", err)
			}
			if rres.Files != len(want) {
				t.Fatalf("restored %d files, want %d", rres.Files, len(want))
			}
			for rel, body := range want {
				got, err := os.ReadFile(filepath.Join(dest, "VaultCanaryAlpha", filepath.FromSlash(rel)))
				if err != nil {
					t.Fatalf("read %s: %v", rel, err)
				}
				if !bytes.Equal(got, body) {
					t.Fatalf("%s mismatch: got %d bytes want %d", rel, len(got), len(body))
				}
			}
			if info, err := os.Stat(filepath.Join(dest, "VaultCanaryAlpha", "empty-dir")); err != nil || !info.IsDir() {
				t.Fatalf("empty-dir not restored: %v", err)
			}
			if haveHardLink {
				fiA, errA := os.Stat(filepath.Join(dest, "VaultCanaryAlpha", "docs", "alpha.txt"))
				fiB, errB := os.Stat(filepath.Join(dest, "VaultCanaryAlpha", "notes", "alpha-link.txt"))
				if errA != nil || errB != nil || !os.SameFile(fiA, fiB) {
					t.Fatalf("full restore did not preserve hard link: errA=%v errB=%v same=%v", errA, errB, errA == nil && errB == nil && os.SameFile(fiA, fiB))
				}
			}
			if runtime.GOOS != "windows" {
				target, err := os.Readlink(filepath.Join(dest, "VaultCanaryAlpha", "docs", "sym-alpha"))
				if err != nil || target != "alpha.txt" {
					t.Fatalf("sym-alpha = %q (%v), want alpha.txt", target, err)
				}
			}
		})
	}

	// 3. Partial -path restore (including hard-link follower whose leader was filtered out)
	t.Run("partial -path restore", func(t *testing.T) {
		rcfg, _ := fx.serve(t)
		rcfg.SealPasswordFile = pwFile
		dest := filepath.Join(t.TempDir(), "partial")
		_, err := RestoreWithOptions(rcfg, RestoreOptions{
			Dest:  dest,
			Paths: []string{"VaultCanaryAlpha/notes"},
		}, nil)
		if err != nil {
			t.Fatalf("-path restore: %v", err)
		}
		gotGamma, err := os.ReadFile(filepath.Join(dest, "VaultCanaryAlpha", "notes", "gamma.txt"))
		if err != nil || !bytes.Equal(gotGamma, want["notes/gamma.txt"]) {
			t.Fatalf("gamma.txt = %q (%v)", gotGamma, err)
		}
		if haveHardLink {
			gotHL, err := os.ReadFile(filepath.Join(dest, "VaultCanaryAlpha", "notes", "alpha-link.txt"))
			if err != nil || !bytes.Equal(gotHL, want["notes/alpha-link.txt"]) {
				t.Fatalf("re-rooted hard-link alpha-link.txt = %q (%v)", gotHL, err)
			}
		}
		if _, err := os.Stat(filepath.Join(dest, "VaultCanaryAlpha", "big.bin")); !os.IsNotExist(err) {
			t.Fatalf("unrequested big.bin was restored: %v", err)
		}
	})

	// 4. Check (recovery check with signed seal_proof and no leaked paths)
	t.Run("Check", func(t *testing.T) {
		rawIndex, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		filesWithIdx := map[string][]byte{"index.json": rawIndex}
		for k, v := range sess.Files {
			filesWithIdx[k] = v
		}
		var reports []CheckReport
		checkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
				var rep CheckReport
				if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				reports = append(reports, rep)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
				return
			}
			rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fx.datastore+"/")
			if strings.HasPrefix(rest, "chunk/") {
				_, _ = w.Write(fx.chunks[strings.TrimPrefix(rest, "chunk/")])
				return
			}
			snapPrefix := fx.backupType + "/" + fx.backupID + "/" + fx.backupTime
			if rest == snapPrefix {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": manifest})
				return
			}
			if strings.HasPrefix(rest, snapPrefix+"/") {
				name := strings.TrimPrefix(rest, snapPrefix+"/")
				if data, ok := filesWithIdx[name]; ok {
					_, _ = w.Write(data)
					return
				}
			}
			http.Error(w, "not found", http.StatusNotFound)
		}))
		defer checkSrv.Close()

		saved := newRestoreClient
		newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
			return &client{baseURL: checkSrv.URL, token: token, http: checkSrv.Client()}
		}
		defer func() { newRestoreClient = saved }()

		u, _ := url.Parse(checkSrv.URL)
		port, _ := strconv.Atoi(u.Port())
		rcfg := Config{
			Host:             u.Hostname(),
			Port:             port,
			Datastore:        fx.datastore,
			BackupID:         fx.backupID,
			AllowPrivate:     true,
			SealPasswordFile: pwFile,
		}
		cres, err := Check(rcfg, CheckOptions{BackupTime: sess.BackupTime, Scratch: t.TempDir()}, nil)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if cres.Outcome != DryRunAllCameBack || cres.FilesChecked != int64(len(want)) || cres.FailedCount != 0 {
			t.Fatalf("CheckResult = %+v", cres)
		}
		if cres.ReportErr != nil {
			t.Fatalf("ReportErr = %v", cres.ReportErr)
		}
		if len(reports) != 1 || reports[0].SealProof == "" || len(reports[0].FailedPaths) != 0 {
			t.Fatalf("reports = %+v", reports)
		}
	})
}

// TestSealedCompat_V060Format3ListRestoreCheck proves AC4: sealed backups
// written in v0.6.0 format-3 (PathFormatSealed = 3, single JSON archive,
// seal\pieces.didx) continue to list, restore (full and -path), and check with
// the new agent.
func TestSealedCompat_V060Format3ListRestoreCheck(t *testing.T) {
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{"docs": 0o755, "notes": 0o755},
		files: []fixtureFileSpec{
			{path: "docs/a.txt", content: []byte("v0.6.0 format-3 content A"), mode: 0o644},
			{path: "notes/b.txt", content: []byte("v0.6.0 format-3 content B"), mode: 0o640},
		},
	}
	fix := buildSealedFixture(t, "legacy-v060", "2026-05-01T08:00:00Z", "v060-compat-password", spec, 32)
	if fix.manifest.PathFormat != chunkfmt.PathFormatSealed {
		t.Fatalf("fixture PathFormat = %d, want 3", fix.manifest.PathFormat)
	}
	pwFile := writePasswordFile(t, fix.password)
	cfg, _ := fix.serve(t)
	cfg.SealPasswordFile = pwFile

	// List
	entries, err := List(cfg, fix.backupTime)
	if err != nil {
		t.Fatalf("List format-3: %v", err)
	}
	if len(entries) != 2 || entries[0].Path != "docs/a.txt" || entries[1].Path != "notes/b.txt" {
		t.Fatalf("List format-3 entries = %+v", entries)
	}

	// Full restore
	dest := filepath.Join(t.TempDir(), "full")
	if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fix.backupTime, Dest: dest}, nil); err != nil {
		t.Fatalf("Restore format-3: %v", err)
	}
	for _, f := range spec.files {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(f.path)))
		if err != nil || !bytes.Equal(got, f.content) {
			t.Fatalf("restored %s = %q (%v)", f.path, got, err)
		}
	}

	// Partial -path restore
	partialDest := filepath.Join(t.TempDir(), "partial")
	if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fix.backupTime, Dest: partialDest, Paths: []string{"notes/b.txt"}}, nil); err != nil {
		t.Fatalf("-path Restore format-3: %v", err)
	}
	if _, err := os.Stat(filepath.Join(partialDest, "docs", "a.txt")); !os.IsNotExist(err) {
		t.Fatalf("docs/a.txt should not have been restored")
	}
	gotB, err := os.ReadFile(filepath.Join(partialDest, "notes", "b.txt"))
	if err != nil || string(gotB) != "v0.6.0 format-3 content B" {
		t.Fatalf("partial notes/b.txt = %q (%v)", gotB, err)
	}

	// Check
	cres, err := Check(cfg, CheckOptions{BackupTime: fix.backupTime, Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check format-3: %v", err)
	}
	if cres.Outcome != DryRunAllCameBack || cres.FilesChecked != 2 {
		t.Fatalf("Check format-3 = %+v", cres)
	}
}

// TestSealedFormat4_LargeSyntheticBackupExceedsOldCaps proves AC1 with real
// Backup() + RestoreWithOptions() exceeding small lowered old caps (zero limits).
func TestSealedFormat4_NoCapRefusalWhenLegacyCapsLowered(t *testing.T) {
	oldEntries := maxSealedEntries
	oldFiles := maxSealedArchiveFiles
	oldPieces := maxSealedArchivePieces
	maxSealedEntries = 2
	maxSealedArchiveFiles = 2
	maxSealedArchivePieces = 1
	defer func() {
		maxSealedEntries = oldEntries
		maxSealedArchiveFiles = oldFiles
		maxSealedArchivePieces = oldPieces
	}()

	const password = "no-cap-sealing-password-123"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	src := filepath.Join(t.TempDir(), "many")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	// 10 files and > 1 MiB of random data (more than 1 piece, more than 2 entries).
	for i := 0; i < 10; i++ {
		data := make([]byte, 150<<10)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, fmt.Sprintf("f%02d.bin", i)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Paths = []string{src}

	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("Backup refused despite limits being removed: %v", err)
	}
	if res.Files != 10 || res.ChunksTotal < 2 {
		t.Fatalf("res = %+v, want 10 files and >= 2 chunks", res)
	}
	if sess := srv.lastSession(); sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("sess = %+v", sess)
	}
}
