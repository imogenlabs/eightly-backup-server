package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestSealedList_ReturnsFilesAndRefusesWithoutKeyOrUnsealed(t *testing.T) {
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{"docs": 0o755},
		files: []fixtureFileSpec{
			{path: "docs/b.txt", content: []byte("12345"), mode: 0o644},
			{path: "docs/a.txt", content: []byte("hi"), mode: 0o644},
			{path: "empty.txt", content: nil, mode: 0o644},
		},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "list-password-1234", spec, 32)
	baseCfg, _ := fix.serve(t)

	t.Run("lists every file sorted after key is given", func(t *testing.T) {
		cfg := baseCfg
		cfg.SealPasswordFile = writePasswordFile(t, fix.password)
		entries, err := List(cfg, "")
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(entries) != 3 {
			t.Fatalf("entries = %+v, want 3", entries)
		}
		if entries[0].Path != "docs/a.txt" || entries[0].Size != 2 ||
			entries[1].Path != "docs/b.txt" || entries[1].Size != 5 ||
			entries[2].Path != "empty.txt" || entries[2].Size != 0 {
			t.Fatalf("unexpected entries: %+v", entries)
		}
	})

	t.Run("refuses sealed backup without key source with ErrSealKeyRequired", func(t *testing.T) {
		t.Setenv("EBS_SEAL_PASSWORD", "")
		_, err := List(baseCfg, "")
		if !errors.Is(err, ErrSealKeyRequired) {
			t.Fatalf("err = %v, want ErrSealKeyRequired", err)
		}
	})

	t.Run("unsealed backup tells user to use dashboard file list", func(t *testing.T) {
		t.Setenv("EBS_SEAL_PASSWORD", "")
		f2 := *fix
		mCopy := *fix.manifest
		mCopy.PathFormat = chunkfmt.PathFormatEscaped
		mCopy.Files = []chunkfmt.ManifestFile{{Filename: "a.txt.didx", Size: 40}}
		f2.manifest = &mCopy
		cfg, _ := f2.serve(t)

		_, err := List(cfg, "")
		if err == nil || !strings.Contains(err.Error(), "dashboard's file list") {
			t.Fatalf("err = %v, want message pointing to dashboard's file list", err)
		}
	})

	t.Run("unsealed backup with sealed layout name refused", func(t *testing.T) {
		t.Setenv("EBS_SEAL_PASSWORD", "")
		f2 := *fix
		mCopy := *fix.manifest
		mCopy.PathFormat = 0
		mCopy.Files = []chunkfmt.ManifestFile{{Filename: chunkfmt.SealHeaderFile, Size: 10}}
		f2.manifest = &mCopy
		cfg, _ := f2.serve(t)

		if _, err := List(cfg, ""); err == nil {
			t.Fatal("expected refusal for sealed layout file under path_format 0")
		}
	})
}

func TestSealedRestore_PieceCacheReusesSharedPieceAndDownloadCaps(t *testing.T) {
	// Two small files packed into one single 64-byte piece: piece must be fetched once.
	spec := fixtureTreeSpec{
		files: []fixtureFileSpec{
			{path: "f1.txt", content: []byte("first-file"), mode: 0o644},
			{path: "f2.txt", content: []byte("second-file"), mode: 0o644},
		},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "cache-password-1234", spec, 1024)
	cfg, _ := fix.serve(t)
	cfg.SealPasswordFile = writePasswordFile(t, fix.password)

	dest := t.TempDir()
	if _, err := Restore(cfg, "", dest, nil); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(fix.pieceHits) != 1 {
		t.Fatalf("unique pieces fetched = %d, want 1", len(fix.pieceHits))
	}
	for id, hits := range fix.pieceHits {
		if hits != 1 {
			t.Errorf("piece %s fetched %d times, want 1 (cached)", id[:12], hits)
		}
	}

	// Oversized seal.blob (> 64 KiB) must be refused before parsing.
	t.Run("oversized seal.blob refused", func(t *testing.T) {
		f2 := *fix
		f2.files = map[string][]byte{}
		for k, v := range fix.files {
			f2.files[k] = v
		}
		f2.files[chunkfmt.SealHeaderFile] = bytes.Repeat([]byte("a"), maxSealedHeaderDownload+1)
		c2, _ := f2.serve(t)
		c2.SealPasswordFile = writePasswordFile(t, fix.password)
		if _, err := Restore(c2, "", filepath.Join(t.TempDir(), "out"), nil); err == nil {
			t.Fatal("expected refusal for oversized seal.blob")
		}
	})

	// Oversized piece (> 4 MiB) must be refused.
	t.Run("oversized piece refused", func(t *testing.T) {
		f2 := *fix
		f2.chunks = map[string][]byte{}
		for id := range fix.chunks {
			f2.chunks[id] = bytes.Repeat([]byte("z"), maxSealedPieceDownload+1)
		}
		c2, _ := f2.serve(t)
		c2.SealPasswordFile = writePasswordFile(t, fix.password)
		if _, err := Restore(c2, "", t.TempDir(), nil); err == nil {
			t.Fatal("expected refusal for oversized piece")
		}
	})
}

func TestSealedCheck_ReportsSealProofAndNoPaths(t *testing.T) {
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{"secrets": 0o700},
		files: []fixtureFileSpec{
			{path: "secrets/taxes-2026.pdf", content: []byte("confidential tax return bytes"), mode: 0o600},
			{path: "secrets/payroll.csv", content: []byte("employee,salary\n"), mode: 0o600},
		},
	}
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "check-password-1234", spec, 32)

	var (
		gotRawBody []byte
		gotReport  CheckReport
		gotPath    string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
			gotPath = r.URL.Path
			body, _ := io.ReadAll(r.Body)
			gotRawBody = body
			_ = json.Unmarshal(body, &gotReport)
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fix.datastore+"/")
		if strings.HasPrefix(rest, "chunk/") {
			dig := strings.TrimPrefix(rest, "chunk/")
			w.Write(fix.chunks[dig])
			return
		}
		prefix := fix.backupType + "/" + fix.backupID
		if rest == prefix {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    []map[string]string{{"timestamp": fix.backupTime}},
			})
			return
		}
		snapPrefix := prefix + "/" + fix.backupTime
		if rest == snapPrefix {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"success": true, "data": fix.manifest})
			return
		}
		if strings.HasPrefix(rest, snapPrefix+"/") {
			name := strings.TrimPrefix(rest, snapPrefix+"/")
			if data, ok := fix.files[name]; ok {
				w.Write(data)
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	orig := newRestoreClient
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		return &client{baseURL: srv.URL, token: token, http: srv.Client()}
	}
	defer func() { newRestoreClient = orig }()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := Config{
		Host:             u.Hostname(),
		Port:             port,
		Datastore:        fix.datastore,
		BackupID:         fix.backupID,
		AllowPrivate:     true,
		SealPasswordFile: writePasswordFile(t, fix.password),
	}

	res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.ReportErr != nil {
		t.Fatalf("ReportErr: %v", res.ReportErr)
	}
	if res.Outcome != DryRunAllCameBack {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, DryRunAllCameBack)
	}
	if res.FilesChecked != 2 || res.FilesTotal != 2 {
		t.Errorf("FilesChecked=%d FilesTotal=%d, want 2/2", res.FilesChecked, res.FilesTotal)
	}
	if gotPath != "/api/checks/main/host/vault/2026-06-01T10:00:00Z" {
		t.Errorf("check POST path = %q", gotPath)
	}
	if gotReport.KeyUsed != "password" {
		t.Errorf("KeyUsed = %q, want password", gotReport.KeyUsed)
	}
	if gotReport.KeyProof != "" {
		t.Errorf("KeyProof = %q, want empty", gotReport.KeyProof)
	}
	if len(gotReport.FailedPaths) != 0 {
		t.Errorf("FailedPaths = %v, want empty", gotReport.FailedPaths)
	}
	if gotReport.SealProof == "" || gotReport.ClaimedAt == nil {
		t.Fatalf("missing SealProof or ClaimedAt: %+v", gotReport)
	}
	// Verify no secret filename or password leaked anywhere in the HTTP request body.
	rawStr := string(gotRawBody)
	for _, secret := range []string{"secrets", "taxes", "payroll", fix.password} {
		if strings.Contains(rawStr, secret) {
			t.Errorf("check report body leaked %q: %s", secret, rawStr)
		}
	}
	// Verify the Ed25519 signature checks out against seal.blob's check_public_key.
	sig, err := base64.StdEncoding.DecodeString(gotReport.SealProof)
	if err != nil {
		t.Fatalf("decode SealProof: %v", err)
	}
	hdr, err := chunkfmt.ParseSealHeader(fix.header)
	if err != nil {
		t.Fatal(err)
	}
	if !chunkfmt.VerifySealedCheckReport(hdr.CheckPublicKey, chunkfmt.SealedCheckReportInput{
		Datastore:      fix.datastore,
		BackupType:     "host",
		BackupID:       fix.backupID,
		BackupTime:     fix.backupTime,
		ManifestSHA256: gotReport.ManifestSHA256,
		Outcome:        gotReport.Outcome,
		Sample:         gotReport.Sample,
		FilesChecked:   gotReport.FilesChecked,
		FilesTotal:     gotReport.FilesTotal,
		ClaimedAt:      gotReport.ClaimedAt.UTC().Format("2006-01-02T15:04:05Z"),
		KeyUsed:        gotReport.KeyUsed,
	}, sig) {
		t.Fatal("VerifySealedCheckReport returned false for agent's seal_proof")
	}

	// Scratch folder must have been cleaned up.
	if _, serr := os.Stat(res.ScratchDir); !os.IsNotExist(serr) {
		t.Errorf("scratch dir %s still exists", res.ScratchDir)
	}
}

func TestSealedCheck_FailureSendsNoPathsAndDowngradeRefuses(t *testing.T) {
	pw := "fail-check-password-123"
	var salt [32]byte
	salt[0] = 3
	k, err := chunkfmt.DeriveSealKey(pw, salt[:], 600_000)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("corrupted file test")
	pid, sealedBytes, err := chunkfmt.SealPiece(k, content)
	if err != nil {
		t.Fatal(err)
	}
	m600 := uint32(0o600)
	arch := &sealedArchive{
		Version: 1, GOOS: "linux", BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
		Pieces: []sealedPiece{{ID: pid, Size: int64(len(content))}},
		Files:  []sealedFile{{Path: "topsecret/medical-records.pdf", Size: int64(len(content)), SHA256: strings.Repeat("b", 64)}},
		Meta: sealedMeta{
			Header:  metaHeader{V: metaVersion, OS: "linux"},
			Entries: []metaEntry{{Path: "topsecret/medical-records.pdf", Kind: kindFile, Mode: &m600}},
		},
	}
	fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{pid: sealedBytes}, map[string]int64{pid: int64(len(sealedBytes))})

	var (
		gotRawBody []byte
		gotReport  CheckReport
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
			gotRawBody, _ = io.ReadAll(r.Body)
			_ = json.Unmarshal(gotRawBody, &gotReport)
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fix.datastore+"/")
		if strings.HasPrefix(rest, "chunk/") {
			w.Write(fix.chunks[strings.TrimPrefix(rest, "chunk/")])
			return
		}
		prefix := fix.backupType + "/" + fix.backupID
		if rest == prefix {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []map[string]string{{"timestamp": fix.backupTime}}})
			return
		}
		snapPrefix := prefix + "/" + fix.backupTime
		if rest == snapPrefix {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"success": true, "data": fix.manifest})
			return
		}
		if strings.HasPrefix(rest, snapPrefix+"/") {
			name := strings.TrimPrefix(rest, snapPrefix+"/")
			if data, ok := fix.files[name]; ok {
				w.Write(data)
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	orig := newRestoreClient
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		return &client{baseURL: srv.URL, token: token, http: srv.Client()}
	}
	defer func() { newRestoreClient = orig }()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := Config{
		Host:             u.Hostname(),
		Port:             port,
		Datastore:        fix.datastore,
		BackupID:         fix.backupID,
		AllowPrivate:     true,
		SealPasswordFile: writePasswordFile(t, pw),
	}

	res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if res.Outcome != DryRunFailed {
		t.Fatalf("Outcome = %q, want failed", res.Outcome)
	}
	if len(gotReport.FailedPaths) != 0 {
		t.Errorf("FailedPaths = %v, want empty", gotReport.FailedPaths)
	}
	if gotReport.KeyProof != "" {
		t.Errorf("KeyProof = %q, want empty", gotReport.KeyProof)
	}
	if gotReport.SealProof == "" || gotReport.KeyUsed != "password" {
		t.Errorf("expected signed failed report with password, got %+v", gotReport)
	}
	for _, secret := range []string{"topsecret", "medical-records", pw} {
		if strings.Contains(string(gotRawBody), secret) {
			t.Errorf("failed report body leaked %q: %s", secret, gotRawBody)
		}
		if strings.Contains(res.Summary, secret) {
			t.Errorf("CheckResult.Summary leaked %q: %q", secret, res.Summary)
		}
	}

	// Missing key source on format-3 backup refuses with ErrSealKeyRequired.
	t.Setenv("EBS_SEAL_PASSWORD", "")
	cfgNoKey := cfg
	cfgNoKey.SealPasswordFile = ""
	if _, err := Check(cfgNoKey, CheckOptions{Scratch: t.TempDir()}, nil); !errors.Is(err, ErrSealKeyRequired) {
		t.Fatalf("check without key err = %v, want ErrSealKeyRequired", err)
	}
}
