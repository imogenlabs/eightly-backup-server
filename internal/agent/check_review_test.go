package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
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

// From the second release review: a report made with the recovery key carries
// a proof the server can check, bound to the backup and the outcome.
func TestCheckReportCarriesAKeyProof(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T10:00:00Z")
	cfg.MasterKey = key

	if _, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(srv.reports) != 1 {
		t.Fatalf("got %d reports, want 1", len(srv.reports))
	}
	rep := srv.reports[0]
	if rep.ClaimedAt == nil {
		t.Fatal("report has no claimed_at for the proof")
	}
	want := chunkfmt.CheckReportProof(key, chunkfmt.CheckReportProofInput{
		Datastore: "ds", BackupType: "host", BackupID: "host1", BackupTime: "2026-05-10T10:00:00Z",
		ManifestSHA256: rep.ManifestSHA256, Outcome: rep.Outcome, Sample: rep.Sample,
		FilesChecked: rep.FilesChecked, FilesTotal: rep.FilesTotal,
		ClaimedAt: rep.ClaimedAt.UTC().Format(time.RFC3339),
	})
	got, err := base64.StdEncoding.DecodeString(rep.KeyProof)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("key_proof = %q, does not prove the key (%v)", rep.KeyProof, err)
	}
}

// From the second release review: a check whose scratch folder could not be
// removed sends no report, so the server never shows it as a pass while
// restored files are left on the disk.
func TestCheckSendsNoReportWhenScratchFolderStays(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T10:00:00Z")
	cfg.MasterKey = key
	saved := removeScratch
	t.Cleanup(func() { removeScratch = saved })
	removeScratch = func(dir string) error { return os.ErrPermission }

	res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.CleanupErr == nil {
		t.Fatal("cleanup failure not reported to the caller")
	}
	if len(srv.reports) != 0 {
		t.Fatalf("sent %d report(s) with the scratch folder still on disk", len(srv.reports))
	}
	_ = os.RemoveAll(res.ScratchDir)
}

// Files appear in both the file list and the metadata list; each is counted
// once in the free-space check.
func TestCheckFreeSpaceCountsEachEntryOnce(t *testing.T) {
	rs := simpleCheckBackup().server(t) // 2 files and 3 folders: 5 entries
	key := signedManifest(t, rs.manifest)
	_, cfg := newCheckTestServer(t, rs, "2026-05-10T12:00:00Z")
	cfg.MasterKey = key
	saved := diskFreeBytes
	t.Cleanup(func() { diskFreeBytes = saved })
	// 31 bytes for the contents plus 5 entries of 4 KiB, with a little spare.
	diskFreeBytes = func(string) (uint64, error) { return 31 + 5*scratchBytesPerEntry + 100, nil }

	if _, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil); err != nil {
		t.Fatalf("a check that fits was refused: %v", err)
	}
}

// The free-space check also needs a free inode for every file and folder.
func TestCheckRefusesWhenTooFewInodes(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T12:00:00Z")
	cfg.MasterKey = key
	saved := diskFreeInodes
	t.Cleanup(func() { diskFreeInodes = saved })
	diskFreeInodes = func(string) (uint64, bool, error) { return 3, true, nil }

	scratchParent := filepath.Join(t.TempDir(), "should-not-be-created")
	_, err := Check(cfg, CheckOptions{Scratch: scratchParent}, nil)
	if err == nil || !strings.Contains(err.Error(), "free") {
		t.Fatalf("err = %v, want a refusal for too few free inodes", err)
	}
	if _, serr := os.Stat(scratchParent); !os.IsNotExist(serr) {
		t.Fatalf("scratch folder was created: %v", serr)
	}
	if len(srv.reports) != 0 {
		t.Fatalf("a refused check sent %d report(s)", len(srv.reports))
	}
}

// From the third release review: a failed check is reported even when its
// scratch folder could not be removed; only a pass is held back.
func TestCheckReportsAFailureEvenWhenScratchFolderStays(t *testing.T) {
	rs := simpleCheckBackup().server(t)
	key := signedManifest(t, rs.manifest)
	badSum := sha256.Sum256([]byte("0123456789abcdef"))
	rs.chunks[hexDigest(badSum)] = []byte("CORRUPTED_BYTES!")
	srv, cfg := newCheckTestServer(t, rs, "2026-05-10T11:00:00Z")
	cfg.MasterKey = key
	saved := removeScratch
	t.Cleanup(func() { removeScratch = saved })
	removeScratch = func(dir string) error { return os.ErrPermission }

	res, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	defer os.RemoveAll(res.ScratchDir)
	if res.Outcome != DryRunFailed {
		t.Fatalf("outcome = %q, want failed", res.Outcome)
	}
	if len(srv.reports) != 1 || srv.reports[0].Outcome != DryRunFailed {
		t.Fatalf("a failure was not reported: %d report(s)", len(srv.reports))
	}
}
