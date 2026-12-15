package agent

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func serveSealedCheckFixture(t *testing.T, fix *sealedFixture) (Config, *int, *CheckReport) {
	t.Helper()
	var (
		postCount int
		gotReport CheckReport
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
			postCount++
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &gotReport)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fix.datastore+"/")
		if strings.HasPrefix(rest, "chunk/") {
			if data, ok := fix.chunks[strings.TrimPrefix(rest, "chunk/")]; ok {
				_, _ = w.Write(data)
				return
			}
			http.Error(w, "chunk not found", http.StatusNotFound)
			return
		}
		prefix := fix.backupType + "/" + fix.backupID
		if rest == prefix {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": []map[string]string{{"timestamp": fix.backupTime}}})
			return
		}
		snapPrefix := prefix + "/" + fix.backupTime
		if rest == snapPrefix {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": fix.manifest})
			return
		}
		if strings.HasPrefix(rest, snapPrefix+"/") {
			name := strings.TrimPrefix(rest, snapPrefix+"/")
			if data, ok := fix.files[name]; ok {
				_, _ = w.Write(data)
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	orig := newRestoreClient
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		return &client{baseURL: srv.URL, token: token, http: srv.Client()}
	}
	t.Cleanup(func() { newRestoreClient = orig })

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
	return cfg, &postCount, &gotReport
}

func TestSealedCheck_ScratchFailureNotReportedAsMismatch_RealMismatchStillFailed(t *testing.T) {
	t.Run("scratch filesystem probe failure never reports failed", func(t *testing.T) {
		spec := fixtureTreeSpec{
			dirs: map[string]uint32{"docs": 0o755},
			files: []fixtureFileSpec{
				{path: "docs/good.txt", content: []byte("perfectly valid sealed file"), mode: 0o644},
			},
		}
		fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "scratch-probe-password-1", spec, 32)
		cfg, postCount, gotReport := serveSealedCheckFixture(t, fix)

		savedPublishLink := publishLink
		t.Cleanup(func() { publishLink = savedPublishLink })
		publishLink = func(*os.Root, string, string) error {
			return errors.New("simulated scratch fs cannot add without replacing")
		}

		res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
		if err == nil {
			if res == nil || res.Outcome == DryRunFailed {
				t.Fatalf("scratch failure was reported as failed: res=%+v, report=%+v (posts=%d)", res, gotReport, *postCount)
			}
		}
		if *postCount > 0 && gotReport.Outcome == DryRunFailed {
			t.Fatalf("scratch failure posted a failed check report to server: %+v", gotReport)
		}
	})

	t.Run("real file mismatch still reports failed", func(t *testing.T) {
		pw := "real-mismatch-password-1"
		var salt [32]byte
		salt[0] = 9
		k, err := chunkfmt.DeriveSealKey(pw, salt[:], 600_000)
		if err != nil {
			t.Fatal(err)
		}
		content := []byte("real file content")
		pid, sealedBytes, err := chunkfmt.SealPiece(k, content)
		if err != nil {
			t.Fatal(err)
		}
		m600 := uint32(0o600)
		arch := &sealedArchive{
			Version: 1, GOOS: "linux", BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
			Pieces: []sealedPiece{{ID: pid, Size: int64(len(content))}},
			Files:  []sealedFile{{Path: "docs/bad.txt", Size: int64(len(content)), SHA256: strings.Repeat("a", 64)}},
			Meta: sealedMeta{
				Header:  metaHeader{V: metaVersion, OS: "linux"},
				Entries: []metaEntry{{Path: "docs/bad.txt", Kind: kindFile, Mode: &m600}},
			},
		}
		fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{pid: sealedBytes}, map[string]int64{pid: int64(len(sealedBytes))})
		cfg, postCount, gotReport := serveSealedCheckFixture(t, fix)

		res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
		if err != nil {
			t.Fatalf("Check returned error on real file mismatch: %v", err)
		}
		if res.Outcome != DryRunFailed {
			t.Fatalf("Outcome = %q, want %q", res.Outcome, DryRunFailed)
		}
		if *postCount != 1 || gotReport.Outcome != DryRunFailed {
			t.Fatalf("expected 1 failed check report posted, got count=%d outcome=%q", *postCount, gotReport.Outcome)
		}
	})
}
