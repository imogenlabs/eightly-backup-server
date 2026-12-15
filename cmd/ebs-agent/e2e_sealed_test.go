// This test runs the real checks handler (including POST /api/checks/... and
// backup.ListAllChecks) in the same process. The server is Linux-only and does
// not compile on Windows.

//go:build !windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/checks"
)

// buildCLISealedServer builds an in-process HTTPS server backed by the REAL
// pkg/api/checks handler (storing index.json and seal.blob on disk — no
// backslash filenames on disk so it runs on Windows too) and serving the
// sealed backup's reader files and pieces from memory.
func buildCLISealedServer(t *testing.T, backupID, ts, password string) (host, port, storeDir string, key chunkfmt.SealKey, closeFn func()) {
	t.Helper()
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())

	var salt [32]byte
	for i := range salt {
		salt[i] = byte(10 + i)
	}
	k, err := chunkfmt.DeriveSealKey(password, salt[:], 600_000)
	if err != nil {
		t.Fatal(err)
	}

	contentA := []byte("top secret alpha file")
	contentB := []byte("top secret beta file")
	sumA := sha256.Sum256(contentA)
	sumB := sha256.Sum256(contentB)

	stream := append(append([]byte(nil), contentA...), contentB...)
	pid, sealedPiece, err := chunkfmt.SealPiece(k, stream)
	if err != nil {
		t.Fatal(err)
	}

	// Build sealed archive JSON matching internal/agent/sealed_archive.go format.
	archJSON, err := json.Marshal(map[string]any{
		"version":     1,
		"goos":        runtime.GOOS,
		"backup_type": "host",
		"backup_id":   backupID,
		"backup_time": ts,
		"pieces":      []map[string]any{{"id": pid, "size": len(stream)}},
		"files": []map[string]any{
			{"path": "private/alpha.txt", "size": len(contentA), "sha256": hex.EncodeToString(sumA[:])},
			{"path": "private/beta.txt", "size": len(contentB), "sha256": hex.EncodeToString(sumB[:])},
		},
		"meta": map[string]any{
			"header": map[string]any{"v": 1, "os": runtime.GOOS},
			"entries": []map[string]any{
				{"p": "private", "k": "d", "m": 0o700},
				{"p": "private/alpha.txt", "k": "f", "m": 0o600},
				{"p": "private/beta.txt", "k": "f", "m": 0o600},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	hdrBytes, parts, err := chunkfmt.SealArchive(k, salt[:], 600_000, archJSON)
	if err != nil {
		t.Fatal(err)
	}
	pidBytes, _ := hex.DecodeString(pid)
	var dig [32]byte
	copy(dig[:], pidBytes)
	var didxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&didxBuf, []chunkfmt.DynamicEntry{
		{EndOffset: uint64(len(sealedPiece)), Digest: dig},
	}); err != nil {
		t.Fatal(err)
	}

	memFiles := map[string][]byte{
		chunkfmt.SealHeaderFile:         hdrBytes,
		chunkfmt.SealArchivePartName(1): parts[0],
		chunkfmt.SealIndexFile:          didxBuf.Bytes(),
	}
	bt, _ := time.Parse(time.RFC3339, ts)
	mf := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   backupID,
		BackupTime: bt,
		CreatedAt:  bt,
		ChunkCount: 1,
		Encrypted:  true,
		PathFormat: chunkfmt.PathFormatSealed,
	}
	names := make([]string, 0, len(memFiles))
	for n := range memFiles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		data := memFiles[n]
		s := sha256.Sum256(data)
		mf.Files = append(mf.Files, chunkfmt.ManifestFile{
			Filename: n,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(s[:]),
		})
		mf.TotalSize += int64(len(data))
	}

	// Write index.json and seal.blob (neither has a backslash!) to the real
	// datastore folder so the real checks.Handler verifies manifest_sha256 and
	// seal.blob's check_public_key end to end.
	storeDir = t.TempDir()
	snapDir := filepath.Join(storeDir, "host", backupID, ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, chunkfmt.SealHeaderFile), hdrBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snapDir, mf); err != nil {
		t.Fatal(err)
	}
	rawIndex, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	memFiles["index.json"] = rawIndex

	owner := &auth.User{ID: "u-owner", Username: "owner", Role: "user"}
	cfg := ds.TestConfig("main", storeDir)
	cfg.Owner = owner.ID
	mgr := ds.NewTestManager(cfg)
	checksHandler := checks.NewHandler(mgr)

	mux := http.NewServeMux()
	checksHandler.RegisterRoutes(mux)
	mux.HandleFunc("/api/reader/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/main/")
		if strings.HasPrefix(rest, "chunk/") {
			if strings.TrimPrefix(rest, "chunk/") == pid {
				w.Write(sealedPiece)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if rest == "host/"+backupID {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []map[string]string{{"timestamp": ts}}})
			return
		}
		if rest == "host/"+backupID+"/"+ts {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"success": true, "data": mf})
			return
		}
		if strings.HasPrefix(rest, "host/"+backupID+"/"+ts+"/") {
			name := strings.TrimPrefix(rest, "host/"+backupID+"/"+ts+"/")
			if data, ok := memFiles[name]; ok {
				w.Write(data)
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	})

	authed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = auth.WithUser(r, owner)
		r = auth.WithTokenName(r, "agent-"+backupID)
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewTLSServer(authed)
	u, _ := url.Parse(srv.URL)
	h, p, _ := net.SplitHostPort(u.Host)
	return h, p, storeDir, k, srv.Close
}

func TestCLI_SealedListRestoreAndCheckEndToEnd(t *testing.T) {
	const (
		backupID = "vault"
		ts       = "2026-06-01T10:00:00Z"
		password = "end-to-end-seal-password"
	)
	host, port, storeDir, key, closeSrv := buildCLISealedServer(t, backupID, ts, password)
	defer closeSrv()

	pwFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rkFile := filepath.Join(t.TempDir(), "rk.txt")
	if err := os.WriteFile(rkFile, []byte(chunkfmt.FormatSealRecoveryKey(key)), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. list without key source exits 2.
	t.Run("list without key exits 2", func(t *testing.T) {
		t.Setenv("EBS_SEAL_PASSWORD", "")
		var out, errout bytes.Buffer
		code := run([]string{"list", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID}, &out, &errout)
		if code != 2 {
			t.Fatalf("code = %d, want 2; stderr=%q", code, errout.String())
		}
	})

	// 2. list with password prints one path per line with size, and -json prints one JSON array.
	t.Run("list plain and json", func(t *testing.T) {
		var out, errout bytes.Buffer
		code := run([]string{"list", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-seal-password-file", pwFile}, &out, &errout)
		if code != 0 {
			t.Fatalf("code = %d, want 0; stderr=%q", code, errout.String())
		}
		if !strings.Contains(out.String(), "private/alpha.txt") || !strings.Contains(out.String(), "private/beta.txt") {
			t.Errorf("unexpected list output: %q", out.String())
		}

		out.Reset()
		errout.Reset()
		code = run([]string{"list", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-seal-recovery-key", rkFile, "-json"}, &out, &errout)
		if code != 0 {
			t.Fatalf("list -json code = %d; stderr=%q", code, errout.String())
		}
		var arr []agent.SealedFileEntry
		if err := json.Unmarshal(out.Bytes(), &arr); err != nil {
			t.Fatalf("list -json invalid array %q: %v", out.String(), err)
		}
		if len(arr) != 2 || arr[0].Path != "private/alpha.txt" || arr[1].Path != "private/beta.txt" {
			t.Fatalf("list -json = %+v", arr)
		}
	})

	// 3. restore without key source exits 2 and leaves dest untouched.
	t.Run("restore without key exits 2", func(t *testing.T) {
		t.Setenv("EBS_SEAL_PASSWORD", "")
		dest := filepath.Join(t.TempDir(), "out")
		var out, errout bytes.Buffer
		code := run([]string{"restore", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-dest", dest}, &out, &errout)
		if code != 2 {
			t.Fatalf("code = %d, want 2; stderr=%q", code, errout.String())
		}
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Error("dest should not have been created")
		}
	})

	// 4. restore with -path restores only the chosen file and prints the standard outcome line.
	t.Run("restore with -path and outcome line", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "partial")
		var out, errout bytes.Buffer
		code := run([]string{"restore", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-dest", dest, "-seal-password-file", pwFile, "-path", "private/alpha.txt"}, &out, &errout)
		if code != 0 {
			t.Fatalf("code = %d, want 0; stderr=%q", code, errout.String())
		}
		if !strings.HasPrefix(out.String(), "OK: restored 1 files, 0 links, 1 folders,") || !strings.Contains(out.String(), "; everything came back") {
			t.Errorf("outcome line = %q", out.String())
		}
		if _, err := os.Stat(filepath.Join(dest, "private", "alpha.txt")); err != nil {
			t.Errorf("alpha.txt missing: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dest, "private", "beta.txt")); !os.IsNotExist(err) {
			t.Error("beta.txt should not have been restored")
		}
	})

	// 5. check without key source exits 2.
	t.Run("check without key exits 2", func(t *testing.T) {
		t.Setenv("EBS_SEAL_PASSWORD", "")
		var out, errout bytes.Buffer
		code := run([]string{"check", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-scratch", t.TempDir()}, &out, &errout)
		if code != 2 {
			t.Fatalf("check without key code = %d, want 2; stderr=%q", code, errout.String())
		}
	})

	// 6. check end-to-end against real pkg/api/checks handler records key_used and no paths.
	t.Run("check end-to-end with real checks handler", func(t *testing.T) {
		var out, errout bytes.Buffer
		code := run([]string{"check", "-server", host, "-port", port, "-token", "tok", "-datastore", "main", "-id", backupID, "-scratch", t.TempDir(), "-seal-recovery-key", rkFile}, &out, &errout)
		if code != 0 {
			t.Fatalf("check code = %d, want 0; stdout=%q stderr=%q", code, out.String(), errout.String())
		}
		if !strings.Contains(out.String(), "everything came back") {
			t.Errorf("check stdout = %q", out.String())
		}

		records, err := bkp.ListAllChecks(storeDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(records) != 1 {
			t.Fatalf("stored check records = %d, want 1", len(records))
		}
		rec := records[0]
		if rec.Outcome != bkp.CheckOutcomeAllCameBack {
			t.Errorf("Outcome = %q, want all_came_back", rec.Outcome)
		}
		if rec.KeyUsed != "recovery_key" {
			t.Errorf("KeyUsed = %q, want recovery_key", rec.KeyUsed)
		}
		if len(rec.FailedPaths) != 0 {
			t.Errorf("FailedPaths = %v, want empty", rec.FailedPaths)
		}
		raw, _ := json.Marshal(rec)
		for _, secret := range []string{"private", "alpha.txt", "beta.txt", password} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("stored check record leaked %q: %s", secret, raw)
			}
		}
	})
}
