package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestBackup_SealFlagValidation(t *testing.T) {
	const password = "flag-validation-sealing-pw"
	cfgFile, pwFile, rkFile := setupSealForTest(t, password)

	src := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// On Windows hooks run through cmd /C, whose argument quoting cannot carry a
	// quoted path (a separate, older limit of hooks there), so the Windows
	// marker lives in a folder without spaces.
	hookDirName, markerName := "hook dir with spaces", "prehook ran"
	if runtime.GOOS == "windows" {
		hookDirName, markerName = "hookdir", "prehook-ran"
	}
	hookDir := filepath.Join(t.TempDir(), hookDirName)
	if err := os.MkdirAll(hookDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hookMarker := filepath.Join(hookDir, markerName)
	preHook := "touch '" + strings.ReplaceAll(hookMarker, "'", `'\''`) + "'"
	if runtime.GOOS == "windows" {
		preHook = `type nul > ` + hookMarker
	}

	// Positive control: prove the exact hook command creates hookMarker even
	// when the path contains spaces, before relying on its absence below.
	if err := runHooks("pre", []string{preHook}, func(string, ...interface{}) {}); err != nil {
		t.Fatalf("positive control hook failed: %v", err)
	}
	if _, err := os.Stat(hookMarker); err != nil {
		t.Fatalf("positive control hook did not create marker %q: %v", hookMarker, err)
	}
	if err := os.Remove(hookMarker); err != nil {
		t.Fatal(err)
	}

	refusalCases := []struct {
		name    string
		mutate  func(*Config)
		wantMsg string
	}{
		{
			name: "no -seal with -seal-password-file",
			mutate: func(c *Config) {
				c.Seal = false
				c.SealPasswordFile = pwFile
			},
			wantMsg: "add -seal to seal this backup, or leave out the sealing options",
		},
		{
			name: "no -seal with -seal-recovery-key",
			mutate: func(c *Config) {
				c.Seal = false
				c.SealRecoveryKeyFile = rkFile
			},
			wantMsg: "add -seal to seal this backup, or leave out the sealing options",
		},
		{
			name: "no -seal with -seal-config",
			mutate: func(c *Config) {
				c.Seal = false
				c.SealConfigFile = cfgFile
			},
			wantMsg: "add -seal to seal this backup, or leave out the sealing options",
		},
		{
			name: "-seal with -seal-recovery-key only",
			mutate: func(c *Config) {
				c.Seal = true
				c.SealConfigFile = cfgFile
				c.SealRecoveryKeyFile = rkFile
			},
			wantMsg: "a sealed backup needs the sealing password; the recovery key is for restoring",
		},
		{
			name: "-seal with both -seal-password-file and -seal-recovery-key",
			mutate: func(c *Config) {
				c.Seal = true
				c.SealConfigFile = cfgFile
				c.SealPasswordFile = pwFile
				c.SealRecoveryKeyFile = rkFile
			},
			wantMsg: "a sealed backup needs the sealing password; the recovery key is for restoring",
		},
	}

	for _, tc := range refusalCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(sealPasswordEnv, "")
			_ = os.Remove(hookMarker)
			srv, base := newFakeSealedServer(t)
			cfg := base
			cfg.Paths = []string{src}
			cfg.PreHooks = []string{preHook}
			tc.mutate(&cfg)

			_, err := Backup(cfg, nil)
			if err == nil || !errors.Is(err, ErrUsage) {
				t.Fatalf("Backup() err = %v, want ErrUsage", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("Backup() err = %q, want substring %q", err.Error(), tc.wantMsg)
			}
			if srv.requestCount() != 0 {
				t.Fatalf("refused backup sent %d requests, want 0", srv.requestCount())
			}
			if _, serr := os.Stat(hookMarker); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("pre-hook ran despite flag refusal (stat err = %v)", serr)
			}
		})
	}

	t.Run("EBS_SEAL_PASSWORD alone without -seal stays allowed", func(t *testing.T) {
		t.Setenv(sealPasswordEnv, password)
		var gotPathFormat int
		var finished bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/backup":
				var req struct {
					PathFormat int `json:"path_format"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				gotPathFormat = req.PathFormat
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"data":    map[string]any{"id": "s1", "path_format": req.PathFormat},
				})
			case strings.HasSuffix(r.URL.Path, "/check-chunks"):
				var req struct {
					Digests []string `json:"digests"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"data":    map[string]any{"missing": req.Digests},
				})
			case strings.HasSuffix(r.URL.Path, "/finish"):
				finished = true
				_, _ = w.Write([]byte(`{"success":true,"data":{"finished":true}}`))
			default:
				_, _ = w.Write([]byte(`{"success":true,"data":{}}`))
			}
		}))
		defer srv.Close()

		saved := newBackupClient
		t.Cleanup(func() { newBackupClient = saved })
		newBackupClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
			c := newClient(host, port, token, pinned, allowPrivate)
			c.baseURL = strings.TrimRight(srv.URL, "/")
			c.http = srv.Client()
			return c
		}

		cfg := Config{
			Host:         "test-unsealed",
			Datastore:    "ds",
			BackupID:     "box1",
			AllowPrivate: true,
			Seal:         false,
			Paths:        []string{src},
		}
		res, err := Backup(cfg, nil)
		if err != nil {
			t.Fatalf("Backup with EBS_SEAL_PASSWORD and no -seal failed: %v", err)
		}
		if res.Files != 1 || !finished || gotPathFormat != chunkfmt.PathFormatEscaped {
			t.Fatalf("got files=%d finished=%v path_format=%d, want 1/true/%d", res.Files, finished, gotPathFormat, chunkfmt.PathFormatEscaped)
		}
	})

	t.Run("-seal with -seal-password-file still works", func(t *testing.T) {
		t.Setenv(sealPasswordEnv, "")
		srv, base := newFakeSealedServer(t)
		cfg := base
		cfg.Seal = true
		cfg.SealConfigFile = cfgFile
		cfg.SealPasswordFile = pwFile
		cfg.Paths = []string{src}

		res, err := Backup(cfg, nil)
		if err != nil {
			t.Fatalf("Backup -seal with password file failed: %v", err)
		}
		if res.Files != 1 {
			t.Fatalf("Files = %d, want 1", res.Files)
		}
		sess := srv.lastSession()
		if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealed {
			t.Fatalf("expected finished sealed session, got %+v", sess)
		}
	})
}
