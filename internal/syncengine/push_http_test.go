package syncengine

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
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
	mgr := ds.NewTestManager(ds.TestConfig("offsite", remoteDir))
	sessions := session.NewSessionManager(mgr)
	t.Cleanup(sessions.Close)
	mux := http.NewServeMux()
	backupapi.NewHandler(sessions, mgr).RegisterRoutes(mux)
	readerapi.NewHandler(mgr).RegisterRoutes(mux)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	client := NewClient(u.Hostname(), port, "", "", 0, true)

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
