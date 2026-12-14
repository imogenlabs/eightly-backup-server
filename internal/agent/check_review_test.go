package agent

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// From the release review: the scratch folder, which holds restored files, is
// removed before the result is reported, so a report never goes out while the
// restored copy is still on disk.
func TestCheckRemovesScratchBeforeReporting(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	cs, cfg := newCheckTestServer(t, rs, "2026-05-10T10:00:00Z")
	cfg.MasterKey = key
	scratchParent := t.TempDir()

	var mu sync.Mutex
	var leftAtReport []string
	inner := cs.handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/checks/") && r.Method == http.MethodPost {
			entries, _ := os.ReadDir(scratchParent)
			mu.Lock()
			for _, e := range entries {
				leftAtReport = append(leftAtReport, e.Name())
			}
			mu.Unlock()
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	saved := newRestoreClient
	t.Cleanup(func() { newRestoreClient = saved })
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		c := newClient(host, port, token, pinned, allowPrivate)
		c.baseURL = strings.TrimRight(srv.URL, "/")
		c.http = srv.Client()
		return c
	}

	res, err := Check(cfg, CheckOptions{Scratch: scratchParent}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Outcome != DryRunAllCameBack || res.ReportErr != nil {
		t.Fatalf("outcome %q, report error %v", res.Outcome, res.ReportErr)
	}
	if len(leftAtReport) != 0 {
		t.Fatalf("the scratch folder was still there when the result was reported: %v", leftAtReport)
	}
}

// The free-space check counts what the file system spends per file and folder,
// not only the bytes, so many small files cannot fill a disk that passed it.
func TestCheckFreeSpaceCountsPerEntryOverhead(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	_, cfg := newCheckTestServer(t, rs, "2026-05-10T12:00:00Z")
	cfg.MasterKey = key

	saved := diskFreeBytes
	t.Cleanup(func() { diskFreeBytes = saved })
	// 28 bytes of contents plus 10% is 31 bytes; offer a little more than that.
	diskFreeBytes = func(string) (uint64, error) { return 64, nil }

	scratchParent := filepath.Join(t.TempDir(), "should-not-be-created")
	if _, err := Check(cfg, CheckOptions{Scratch: scratchParent}, nil); err == nil {
		t.Fatal("a check with room for the bytes but not for the files and folders started")
	}
	if _, serr := os.Stat(scratchParent); !os.IsNotExist(serr) {
		t.Fatalf("scratch folder was created: %v", serr)
	}
}

// A backed-up file or folder with no permissions for its owner must still be
// checked when the check does not run as root, and its scratch copy removed.
func TestCheckHandlesEntriesWithNoPermissions(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix permissions and a non-root user")
	}
	b := metaBackup{
		files: map[string]string{
			"app/locked/secret.txt": "top secret\n",
			"app/shadow":            "no access\n",
		},
		meta: []metaEntry{
			{Path: "app", Kind: kindDir, Mode: u32(0o755)},
			{Path: "app/locked", Kind: kindDir, Mode: u32(0o000)},
			{Path: "app/locked/secret.txt", Kind: kindFile, Mode: u32(0o000)},
			{Path: "app/shadow", Kind: kindFile, Mode: u32(0o000)},
		},
	}
	rs := b.server(t)
	key := signedManifest(t, rs.manifest)
	_, cfg := newCheckTestServer(t, rs, "2026-05-10T10:00:00Z")
	cfg.MasterKey = key
	scratchParent := t.TempDir()

	res, err := Check(cfg, CheckOptions{Scratch: scratchParent}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Outcome != DryRunAllCameBack {
		t.Fatalf("outcome = %q (%s, failed %v), want all_came_back", res.Outcome, res.Summary, res.FailedPaths)
	}
	if entries, _ := os.ReadDir(scratchParent); len(entries) != 0 {
		t.Fatalf("scratch copy left behind: %d entries", len(entries))
	}
}

// Folders with no permissions inside folders with no permissions are removed.
func TestRemoveScratchDirNestedNoPermissionFolders(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix permissions and a non-root user")
	}
	dir := filepath.Join(t.TempDir(), "ebs-check-1")
	deep := filepath.Join(dir, "a", "b", "c")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{deep, filepath.Dir(deep), filepath.Join(dir, "a")} {
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeScratchDir(dir); err != nil {
		t.Fatalf("removeScratchDir: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("folder still there: %v", err)
	}
}
