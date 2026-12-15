package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Finding #5: checkSealed must fetch and verify pieces belonging only to
// hard-link followers, even though restoreFollower links them to the leader.
func TestSealedCheck_DetectsMissingHardLinkFollowerPiece(t *testing.T) {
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
	// Piece size 50 =>
	//   piece 0: a[0:40] + spacer[0:10]
	//   piece 1: spacer[10:30] + b[0:30]
	//   piece 2: b[30:40] (belongs ONLY to hard-link follower docs/b.txt)
	fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "hardlink-check-password-1", spec, 50)

	followerOnlyPiece, _, err := chunkfmt.SealPiece(fix.key, body[30:40])
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fix.chunks[followerOnlyPiece]; !ok {
		t.Fatalf("follower-only piece %s not found in fixture chunks", followerOnlyPiece[:12])
	}
	delete(fix.chunks, followerOnlyPiece)

	cfg, postCount, gotReport := serveSealedCheckFixture(t, fix)
	res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check returned unexpected error: %v", err)
	}
	if res.Outcome != DryRunFailed || res.FailedCount < 1 {
		t.Fatalf("Check missed missing follower-only piece: outcome=%q failed=%d", res.Outcome, res.FailedCount)
	}
	if *postCount != 1 || gotReport.Outcome != DryRunFailed {
		t.Fatalf("expected 1 failed report, got posts=%d report=%+v", *postCount, gotReport)
	}
}

// Finding #17: openSealedBackup must verify manifest BackupType, BackupID, and
// BackupTime match the requested snapshot identity.
func TestOpenSealedBackup_RejectsMismatchedManifestIdentity(t *testing.T) {
	spec := fixtureTreeSpec{
		dirs:  map[string]uint32{"docs": 0o755},
		files: []fixtureFileSpec{{path: "docs/a.txt", content: []byte("hello"), mode: 0o644}},
	}
	for _, tc := range []struct {
		name   string
		mutate func(fix *sealedFixture)
	}{
		{
			name: "wrong backup_id",
			mutate: func(fix *sealedFixture) {
				fix.manifest.BackupID = "other-host"
			},
		},
		{
			name: "wrong backup_type",
			mutate: func(fix *sealedFixture) {
				fix.manifest.BackupType = "vm"
			},
		},
		{
			name: "wrong backup_time",
			mutate: func(fix *sealedFixture) {
				fix.manifest.BackupTime = time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "identity-check-password-1", spec, 64)
			tc.mutate(fix)
			raw, err := json.Marshal(fix.manifest)
			if err != nil {
				t.Fatal(err)
			}
			fix.rawIndex = raw
			fix.files["index.json"] = raw

			cfg, postCount, _ := serveSealedCheckFixture(t, fix)
			if _, err := List(cfg, fix.backupTime); err == nil {
				t.Fatalf("List accepted manifest with %s, want error", tc.name)
			}
			if _, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil); err == nil {
				t.Fatalf("Check accepted manifest with %s, want error", tc.name)
			}
			if *postCount != 0 {
				t.Fatalf("Check posted %d reports for mismatched manifest identity, want 0", *postCount)
			}
		})
	}
}

// Finding #19: transient HTTP 503 must not post a signed "failed" check report,
// and reportSealedUnlessLeftBehind must suppress reporting on CleanupErr for
// DryRunLeftOff as well as DryRunAllCameBack.
func TestSealedCheck_TransientHTTP503NeverPostsFailed_AndLeftOffCleanupSuppress(t *testing.T) {
	t.Run("transient HTTP 503 during chunk fetch does not post failed report", func(t *testing.T) {
		spec := fixtureTreeSpec{
			dirs:  map[string]uint32{"docs": 0o755},
			files: []fixtureFileSpec{{path: "docs/a.txt", content: []byte("transient error test payload"), mode: 0o644}},
		}
		fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "transient-503-password-1", spec, 64)

		var postCount int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
				postCount++
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"data":{"recorded":true}}`))
				return
			}
			rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fix.datastore+"/")
			if strings.HasPrefix(rest, "chunk/") {
				http.Error(w, "upstream temporarily unavailable", http.StatusServiceUnavailable)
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
		if err == nil {
			t.Fatalf("Check succeeded on HTTP 503 chunk fetch: res=%+v, want error", res)
		}
		if postCount != 0 {
			t.Fatalf("Check posted %d report(s) on transient HTTP 503, want 0", postCount)
		}
	})

	t.Run("DryRunLeftOff with CleanupErr suppresses report", func(t *testing.T) {
		var posts int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			posts++
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		c := &client{baseURL: srv.URL, http: srv.Client()}
		res := &CheckResult{
			Outcome:    DryRunLeftOff,
			CleanupErr: errors.New("scratch folder still mounted"),
		}
		err := reportSealedUnlessLeftBehind(c, Config{Datastore: "main"}, "vault", "2026-06-01T10:00:00Z", strings.Repeat("a", 64), nil, &openedSealedBackup{keyUsed: "password"}, res)
		if err == nil || !strings.Contains(err.Error(), "not sent") {
			t.Fatalf("err = %v, want 'not sent' suppression error", err)
		}
		if posts != 0 {
			t.Fatalf("posted %d reports despite CleanupErr on DryRunLeftOff, want 0", posts)
		}
	})
}

// Finding #20: client.getJSON must cap oversized JSON responses rather than
// reading unbounded memory from a hostile server. The cap is 1 GiB so a large
// normal backup's file list still reads; the test lowers it to stay small.
func TestClientGetJSON_CapsOversizedResponse(t *testing.T) {
	if maxJSONResponseBytes != 1<<30 {
		t.Fatalf("maxJSONResponseBytes = %d, want 1 GiB", maxJSONResponseBytes)
	}
	saved := jsonResponseCap
	jsonResponseCap = 16 << 20
	defer func() { jsonResponseCap = saved }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"success":true,"data":{"backup_id":"`)
		chunk := bytes.Repeat([]byte("a"), 1<<20)
		for i := 0; i < 18; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = io.WriteString(w, `"}}`)
	}))
	defer srv.Close()

	c := &client{baseURL: srv.URL, http: srv.Client()}
	_, err := c.GetManifest("main", "host", "vault", "2026-06-01T10:00:00Z")
	if err == nil {
		t.Fatal("GetManifest accepted an 18 MiB JSON response, want size cap error")
	}
	if !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("err = %v, want size cap error", err)
	}
}
