package config_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cfg "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/agents"
	datastoreapi "github.com/imogenlabs/eightly-backup-server/pkg/api/datastore"
)

func TestEnsureDirectoriesFirstStart(t *testing.T) {
	root := t.TempDir()
	data, config := filepath.Join(root, "data"), filepath.Join(root, "config")
	t.Cleanup(cfg.SetBasePath(data))
	t.Cleanup(ds.SetJobBasePath(data + string(filepath.Separator)))
	t.Setenv("EBS_CONFIG_DIR", config)
	if err := cfg.EnsureDirectories(); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{data: 0750, config: 0755} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode().Perm() != mode {
			t.Fatalf("%s: got %s want %o", path, info.Mode(), mode)
		}
		t.Logf("%s mode %04o", filepath.Base(path), info.Mode().Perm())
	}
	mgr, err := cfg.NewManager()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	agents.NewHandler(mgr).RegisterRoutes(mux)
	datastoreapi.NewHandler(ds.NewTestManagerWithPath(filepath.Join(data, "datastores.json")), mgr, nil).RegisterRoutes(mux)
	for _, tc := range []struct{ path, body, file string }{
		{"/api/datastores", `{"name":"main","path":` + `"` + filepath.Join(root, "backups") + `"}`, "datastores.json"},
		{"/api/agents/enroll-tokens", `{"name":"laptop","ttl_minutes":60}`, "enroll-tokens.json"},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
		var response struct{ Success bool }
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 200 || !response.Success {
			t.Fatalf("POST %s: %d %s", tc.path, rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(data, tc.file)); err != nil {
			t.Fatal(err)
		}
		t.Logf("POST %s: %d success=%v; %s persisted", tc.path, rec.Code, response.Success, tc.file)
	}
	if _, err := os.Stat(filepath.Join(data, "main-verify-jobs.json")); err != nil {
		t.Fatal(err)
	}
	// Restart must preserve existing contents and permissions.
	marker := filepath.Join(config, "keep")
	if err := os.WriteFile(marker, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(config, 0700); err != nil {
		t.Fatal(err)
	}
	if err := cfg.EnsureDirectories(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != "unchanged" {
		t.Fatalf("existing data changed: %q %v", content, err)
	}
	info, err := os.Stat(config)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("existing permissions changed: %v", err)
	}
}

func TestEnsureDirectoriesNamesFailure(t *testing.T) {
	for _, blocked := range []string{"data", "config"} {
		t.Run(blocked, func(t *testing.T) {
			root := t.TempDir()
			data, config := filepath.Join(root, "data"), filepath.Join(root, "config")
			t.Cleanup(cfg.SetBasePath(data))
			t.Setenv("EBS_CONFIG_DIR", config)
			path := filepath.Join(root, blocked)
			if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			err := cfg.EnsureDirectories()
			if err == nil || !strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "\n") {
				t.Fatalf("want single-line error naming %s, got %v", path, err)
			}
			content, readErr := os.ReadFile(path)
			if readErr != nil || string(content) != "keep" {
				t.Fatalf("existing file changed: %q %v", content, readErr)
			}
			t.Log(err)
		})
	}
}
