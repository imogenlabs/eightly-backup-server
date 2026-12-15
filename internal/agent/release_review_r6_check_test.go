package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Review-51 Major #5: sealedPieceCache.get must classify the server's HTTP 500
// damaged-chunk response as sealedDataError so ebs-agent check posts a failed
// recovery check report (both on normal files and hard-link followers), while
// keeping generic HTTP 500 and 503 transient without claiming a scratch-folder
// problem in the log.
func TestSealedCheck_DamagedChunkHTTP500ReportsFailed(t *testing.T) {
	serveWithChunkOverride := func(t *testing.T, fix *sealedFixture, chunkOverride func(w http.ResponseWriter, digest string) bool) (Config, *int, *CheckReport) {
		t.Helper()
		var postCount int
		var gotReport CheckReport
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
				postCount++
				_ = json.NewDecoder(r.Body).Decode(&gotReport)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
				return
			}
			rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fix.datastore+"/")
			if strings.HasPrefix(rest, "chunk/") {
				dig := strings.TrimPrefix(rest, "chunk/")
				if chunkOverride != nil && chunkOverride(w, dig) {
					return
				}
				if data, ok := fix.chunks[dig]; ok {
					_, _ = w.Write(data)
					return
				}
				http.Error(w, "not found", http.StatusNotFound)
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
				if data, ok := fix.files[strings.TrimPrefix(rest, snapPrefix+"/")]; ok {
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

	writeDamagedChunk500 := func(w http.ResponseWriter, dig string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": false,
			"error":   fmt.Sprintf("chunk %.12s is damaged; run Verify on the datastore to repair it from a remote copy or list what it affects", dig),
		})
	}

	t.Run("normal file piece returning server damaged-chunk HTTP 500 posts failed report", func(t *testing.T) {
		spec := fixtureTreeSpec{
			dirs:  map[string]uint32{"docs": 0o755},
			files: []fixtureFileSpec{{path: "docs/a.txt", content: []byte("damaged chunk payload"), mode: 0o644}},
		}
		fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "damaged-500-password-1", spec, 64)

		cfg, postCount, gotReport := serveWithChunkOverride(t, fix, func(w http.ResponseWriter, dig string) bool {
			writeDamagedChunk500(w, dig)
			return true
		})

		res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
		if err != nil {
			t.Fatalf("Check returned error on server-reported damaged chunk: %v", err)
		}
		if res.Outcome != DryRunFailed || res.FailedCount < 1 {
			t.Fatalf("outcome=%q failed=%d, want failed with count >= 1", res.Outcome, res.FailedCount)
		}
		if *postCount != 1 || gotReport.Outcome != DryRunFailed {
			t.Fatalf("posts=%d report=%+v, want 1 failed report", *postCount, gotReport)
		}
	})

	t.Run("hard-link follower piece returning server damaged-chunk HTTP 500 posts failed report", func(t *testing.T) {
		body := make([]byte, 40)
		for i := range body {
			body[i] = byte(i*7 + 1)
		}
		spacer := make([]byte, 30)
		for i := range spacer {
			spacer[i] = byte(i*13 + 99)
		}
		spec := fixtureTreeSpec{
			dirs: map[string]uint32{"docs": 0o755},
			files: []fixtureFileSpec{
				{path: "docs/a.txt", content: body, mode: 0o644},
				{path: "docs/spacer.txt", content: spacer, mode: 0o644},
				{path: "docs/b.txt", content: body, mode: 0o644, hardOf: "docs/a.txt"},
			},
		}
		fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "damaged-follower-500-pw", spec, 50)
		followerOnlyPiece, _, err := chunkfmt.SealPiece(fix.key, body[30:40])
		if err != nil {
			t.Fatal(err)
		}

		cfg, postCount, gotReport := serveWithChunkOverride(t, fix, func(w http.ResponseWriter, dig string) bool {
			if dig == followerOnlyPiece {
				writeDamagedChunk500(w, dig)
				return true
			}
			return false
		})

		res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
		if err != nil {
			t.Fatalf("Check returned error on damaged follower piece: %v", err)
		}
		if res.Outcome != DryRunFailed || res.FailedCount < 1 {
			t.Fatalf("outcome=%q failed=%d, want failed with count >= 1", res.Outcome, res.FailedCount)
		}
		if *postCount != 1 || gotReport.Outcome != DryRunFailed {
			t.Fatalf("posts=%d report=%+v, want 1 failed report", *postCount, gotReport)
		}
	})

	t.Run("generic HTTP 500 remains transient, posts 0 reports, and does not blame scratch folder", func(t *testing.T) {
		spec := fixtureTreeSpec{
			dirs:  map[string]uint32{"docs": 0o755},
			files: []fixtureFileSpec{{path: "docs/a.txt", content: []byte("generic 500 payload"), mode: 0o644}},
		}
		fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "generic-500-password-1", spec, 64)

		cfg, postCount, _ := serveWithChunkOverride(t, fix, func(w http.ResponseWriter, dig string) bool {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"error":"open datastore key"}`))
			return true
		})

		var logs []string
		res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, func(line string) {
			logs = append(logs, line)
		})
		if err == nil {
			t.Fatalf("Check succeeded on generic HTTP 500: res=%+v, want error", res)
		}
		if *postCount != 0 {
			t.Fatalf("Check posted %d report(s) on generic HTTP 500, want 0", *postCount)
		}
		joined := strings.Join(logs, "\n")
		if strings.Contains(joined, "scratch folder") {
			t.Fatalf("log falsely blamed scratch folder on HTTP 500: %q", joined)
		}
	})
}
