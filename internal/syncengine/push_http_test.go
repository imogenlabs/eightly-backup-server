package syncengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	backupapi "github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
	readerapi "github.com/imogenlabs/eightly-backup-server/pkg/api/reader"
)

func TestMain(m *testing.M) {
	code := m.Run()
	bkp.CloseAllChunkIndexes()
	os.Exit(code)
}

// The push client talks to the real ingest handler, as it does between two
// servers. Each side has its own datastore key, so what travels must be
// something the receiver can open and check, not the sender's sealed bytes.
func TestRunPushToRealReceivingHandler(t *testing.T) {
	local := t.TempDir()
	digests := buildLocalSnapshot(t, local)

	remoteDir := t.TempDir()
	srv, client, _, _ := receivingServer(t, remoteDir)
	defer srv.Close()

	res, err := RunPush(local, client, "offsite", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 0 || res.SnapshotsPushed != 1 || res.ChunksPushed != len(digests) {
		t.Fatalf("push against the real handler failed: %+v", res)
	}

	cs, err := bkp.NewEncryptedChunkStore(remoteDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range digests {
		if err := cs.VerifyChunk(d); err != nil {
			t.Errorf("remote chunk %s does not read back: %v", d[:12], err)
		}
	}

	// Restore from the receiver through its reader API and compare with the
	// source: the snapshot is listed, its manifest and index come back, and the
	// chunks it names reassemble to the same bytes the sender holds.
	snaps, err := client.ListSnapshots("offsite", "vm", "100")
	if err != nil || len(snaps) != 1 {
		t.Fatalf("receiver snapshots = %v, %v", snaps, err)
	}
	ts := snaps[0]
	if _, err := client.GetManifest("offsite", "vm", "100", ts); err != nil {
		t.Fatalf("receiver manifest: %v", err)
	}
	gotIdx, err := client.GetFile("offsite", "vm", "100", ts, "disk.img.fidx")
	if err != nil {
		t.Fatal(err)
	}
	wantIdx, err := os.ReadFile(filepath.Join(local, "vm", "100", "2026-06-05T12:00:00Z", "disk.img.fidx"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotIdx, wantIdx) {
		t.Error("index restored from the receiver differs from the source")
	}
	src, err := bkp.NewEncryptedChunkStore(local)
	if err != nil {
		t.Fatal(err)
	}
	var want, got []byte
	for _, d := range digests {
		w, err := src.GetChunk(d)
		if err != nil {
			t.Fatal(err)
		}
		g, err := client.GetChunk("offsite", d)
		if err != nil {
			t.Fatalf("restore chunk %s from receiver: %v", d[:12], err)
		}
		want, got = append(want, w...), append(got, g...)
	}
	if !bytes.Equal(got, want) {
		t.Error("data restored from the receiver differs from the source")
	}
}

// A path_format 2 snapshot keeps its file names through a push: restoring it
// from the receiver with the agent gives back a__b.txt, not a%5F%5Fb.txt.
func TestPushKeepsPathFormatThroughToAgentRestore(t *testing.T) {
	local := t.TempDir()
	cs, err := bkp.NewEncryptedChunkStore(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	const ts = "2026-11-29T12:00:00Z"
	snapDir := filepath.Join(local, "host", "h1", ts)
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// index name -> original path and content (names as agent path format 2 writes them)
	files := []struct{ index, rel, body string }{
		{"a%5F%5Fb.txt.didx", "a__b.txt", "double underscore in the middle"},
		{"%5F%5Finit%5F%5F.py.didx", "__init__.py", "dunder file"},
		{"dir__c%5Fd.txt.didx", "dir/c_d.txt", "nested with underscore"},
	}
	for _, f := range files {
		sum := sha256.Sum256([]byte(f.body))
		if _, err := cs.PutChunk(hex.EncodeToString(sum[:]), []byte(f.body)); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := chunkfmt.WriteDynamicIndex(&buf, []chunkfmt.DynamicEntry{{EndOffset: uint64(len(f.body)), Digest: sum}}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, f.index), buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := &chunkfmt.Manifest{BackupType: "host", BackupID: "h1", PathFormat: chunkfmt.PathFormatEscaped,
		BackupTime: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	remoteDir := t.TempDir()
	srv, client, host, port := receivingServer(t, remoteDir)
	defer srv.Close()

	res, err := RunPush(local, client, "offsite", nil)
	if err != nil || len(res.Errors) != 0 || res.SnapshotsPushed != 1 {
		t.Fatalf("push: %+v, %v", res, err)
	}

	mk, err := chunkfmt.LoadOrCreateMasterKey(remoteDir)
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	_, err = agent.Restore(agent.Config{Host: host, Port: port, Datastore: "offsite", BackupID: "h1",
		AllowPrivate: true, MasterKey: mk[:]}, "", dest, nil)
	if err != nil {
		t.Fatalf("restore from the receiver: %v", err)
	}
	for _, f := range files {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(f.rel)))
		if err != nil {
			t.Errorf("%s not restored under its own name: %v", f.rel, err)
			continue
		}
		if string(got) != f.body {
			t.Errorf("%s restored with different bytes", f.rel)
		}
	}
}

// A receiver that does not echo path_format cannot keep the names, so that
// snapshot fails with a clear message instead of being copied wrongly.
func TestPushFailsWhenReceiverDoesNotEchoPathFormat(t *testing.T) {
	local := t.TempDir()
	snapDir := filepath.Join(local, "host", "h1", "2026-11-29T12:00:00Z")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cs, _ := bkp.NewEncryptedChunkStore(local)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	m := &chunkfmt.Manifest{BackupType: "host", BackupID: "h1", PathFormat: chunkfmt.PathFormatEscaped,
		BackupTime: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		t.Fatal(err)
	}

	cancelled := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			w.Write([]byte(`{"success":true,"data":[]}`))
		case r.Method == http.MethodDelete:
			cancelled = true
			w.Write([]byte(`{"success":true}`))
		default: // an old server: no path_format in the reply
			w.Write([]byte(`{"success":true,"data":{"id":"old-1"}}`))
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	client := NewClient(u.Hostname(), port, "", "", 0, true)

	res, err := RunPush(local, client, "offsite", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotsPushed != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "too old to keep this backup's file names") {
		t.Fatalf("want one clear failure, got %+v", res)
	}
	if !cancelled {
		t.Error("the half-open session was not cancelled")
	}
}

func TestRunPushPassesTheSnapshotsPathFormat(t *testing.T) {
	local := t.TempDir()
	buildLocalSnapshot(t, local)
	snap := filepath.Join(local, "vm", "100", "2026-06-05T12:00:00Z")
	m, err := chunkfmt.ReadManifest(snap)
	if err != nil {
		t.Fatal(err)
	}
	m.PathFormat = chunkfmt.PathFormatEscaped
	if err := chunkfmt.WriteManifest(snap, m); err != nil {
		t.Fatal(err)
	}
	p := newFakePusher()
	if _, err := RunPush(local, p, "remote", nil); err != nil {
		t.Fatal(err)
	}
	if len(p.pathFormats) != 1 || p.pathFormats[0] != chunkfmt.PathFormatEscaped {
		t.Errorf("CreateSession got path formats %v, want [2]", p.pathFormats)
	}
}

// receivingServer starts a TLS server running the real ingest and reader
// handlers over a fresh datastore called "offsite" at dir.
func receivingServer(t *testing.T, dir string) (*httptest.Server, *Client, string, int) {
	t.Helper()
	mgr := ds.NewTestManager(ds.TestConfig("offsite", dir))
	sessions := session.NewSessionManager(mgr)
	t.Cleanup(sessions.Close)
	mux := http.NewServeMux()
	backupapi.NewHandler(sessions, mgr).RegisterRoutes(mux)
	readerapi.NewHandler(mgr).RegisterRoutes(mux)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	}))
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	return srv, NewClient(u.Hostname(), port, "", "", 0, true), u.Hostname(), port
}
