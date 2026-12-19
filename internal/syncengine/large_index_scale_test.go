package syncengine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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

// TestLargeIndexOver128MiB_UploadSyncAndRestore proves EBS-248 end to end:
// a single file whose .didx index exceeds the old 128 MiB cap (4,000,000
// entries = 160,004,096 bytes) uploads through the real backup handler,
// finishes, sync-pushes to a second server, sync-pulls to a third datastore,
// passes server verify, and restores cleanly through the real agent with
// exact byte-for-byte SHA-256 verification and bounded memory.
func TestLargeIndexOver128MiB_UploadSyncAndRestore(t *testing.T) {
	const (
		numEntries    = 4_000_000
		chunkLen      = 16
		uniqueChunks  = 4
		entriesPerRun = numEntries / uniqueChunks
		wantDidxSize  = 4096 + numEntries*40 // 160,004,096 bytes (> 128 MiB)
		wantFileSize  = int64(numEntries) * chunkLen
		heapBound     = 256 << 20
	)

	start := time.Now()
	var (
		chunks  [uniqueChunks][]byte
		digests [uniqueChunks][32]byte
		hexDigs [uniqueChunks]string
	)
	for i := 0; i < uniqueChunks; i++ {
		b := make([]byte, chunkLen)
		for j := range b {
			b[j] = byte(i*37 + j + 1)
		}
		chunks[i] = b
		digests[i] = sha256.Sum256(b)
		hexDigs[i] = hex.EncodeToString(digests[i][:])
	}

	// Build the 160 MiB .didx on disk in O(1) RAM and compute the expected
	// SHA-256 of the logical 64,000,000-byte file.
	didxFile, err := os.CreateTemp(t.TempDir(), "bigdisk-*.didx")
	if err != nil {
		t.Fatal(err)
	}
	defer didxFile.Close()
	dw, err := chunkfmt.NewDynamicIndexFileWriter(didxFile)
	if err != nil {
		t.Fatal(err)
	}
	wantContentHash := sha256.New()
	var endOff uint64
	for c := 0; c < uniqueChunks; c++ {
		for k := 0; k < entriesPerRun; k++ {
			endOff += chunkLen
			if err := dw.WriteEntry(chunkfmt.DynamicEntry{EndOffset: endOff, Digest: digests[c]}); err != nil {
				t.Fatal(err)
			}
			wantContentHash.Write(chunks[c])
		}
	}
	didxSize, err := dw.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if didxSize != wantDidxSize || didxSize <= 128<<20 {
		t.Fatalf("didx size = %d, want %d (> 128 MiB)", didxSize, wantDidxSize)
	}
	wantContentSum := hex.EncodeToString(wantContentHash.Sum(nil))

	// Server A (ingest + reader) and Server B (offsite sync target).
	dirA := t.TempDir()
	srvA, clientA, _, _ := receivingServerForStore(t, "primary", dirA)
	defer srvA.Close()

	dirB := t.TempDir()
	srvB, clientB, hostB, portB := receivingServerForStore(t, "offsite", dirB)
	defer srvB.Close()

	// 1. Upload chunks + >128 MiB .didx + Finish on Server A.
	const ts = "2026-08-01T12:00:00Z"
	sid, err := clientA.CreateSession("primary", "host", "vmhost", ts, chunkfmt.PathFormatEscaped)
	if err != nil {
		t.Fatalf("CreateSession A: %v", err)
	}
	for i := 0; i < uniqueChunks; i++ {
		comp, cerr := chunkfmt.CompressChunk(chunks[i])
		if cerr != nil {
			t.Fatal(cerr)
		}
		if err := clientA.UploadChunk(sid, hexDigs[i], comp); err != nil {
			t.Fatalf("UploadChunk %d: %v", i, err)
		}
	}
	if err := clientA.UploadFileReader(sid, "dynamic-index", "bigdisk.img.didx", didxFile, didxSize); err != nil {
		t.Fatalf("UploadFileReader (>128 MiB .didx): %v", err)
	}
	if err := clientA.FinishSession(sid); err != nil {
		t.Fatalf("FinishSession A: %v", err)
	}
	t.Logf("uploaded 4M-entry (%d bytes) .didx + finished in %s", didxSize, time.Since(start).Round(time.Millisecond))

	// 2. Sync Push: Server A -> Server B over real HTTP.
	pushRes, err := RunPush(dirA, clientB, "offsite", nil)
	if err != nil {
		t.Fatalf("RunPush: %v", err)
	}
	if len(pushRes.Errors) != 0 || pushRes.SnapshotsPushed != 1 || pushRes.ChunksPushed != uniqueChunks {
		t.Fatalf("RunPush unexpected result: %+v", pushRes)
	}
	snapB := filepath.Join(dirB, "host", "vmhost", ts)
	if fi, err := os.Stat(filepath.Join(snapB, "bigdisk.img.didx")); err != nil || fi.Size() != wantDidxSize {
		t.Fatalf("Server B .didx stat = %v (err %v), want %d bytes", fi, err, wantDidxSize)
	}

	// 3. Sync Pull: Server B -> Local Datastore C over real HTTP.
	dirC := t.TempDir()
	pullRes, err := RunSync(dirC, clientB, "offsite", nil)
	if err != nil {
		t.Fatalf("RunSync: %v", err)
	}
	if len(pullRes.Errors) != 0 || pullRes.SnapshotsPulled != 1 || pullRes.ChunksPulled != uniqueChunks {
		t.Fatalf("RunSync unexpected result: %+v", pullRes)
	}
	snapC := filepath.Join(dirC, "host", "vmhost", ts)
	if fi, err := os.Stat(filepath.Join(snapC, "bigdisk.img.didx")); err != nil || fi.Size() != wantDidxSize {
		t.Fatalf("Datastore C .didx stat = %v (err %v), want %d bytes", fi, err, wantDidxSize)
	}

	// Verify pulled datastore C through server-side Verify.
	verRes, err := bkp.RunVerify(dirC)
	if err != nil {
		t.Fatalf("RunVerify C: %v", err)
	}
	if len(verRes.Errors) != 0 || verRes.SnapshotsChecked != 1 || verRes.ChunksOK == 0 {
		t.Fatalf("RunVerify C unexpected result: %+v", verRes)
	}

	// 4. Restore from Server B via real agent.Restore and verify exact contents.
	mkB, err := chunkfmt.LoadMasterKey(dirB)
	if err != nil {
		t.Fatalf("LoadMasterKey B: %v", err)
	}
	restoreDir := t.TempDir()
	res, err := agent.Restore(agent.Config{
		Host:         hostB,
		Port:         portB,
		Datastore:    "offsite",
		BackupID:     "vmhost",
		AllowPrivate: true,
		MasterKey:    mkB[:],
	}, ts, restoreDir, nil)
	if err != nil {
		t.Fatalf("agent.Restore: %v", err)
	}
	if res.Files != 1 || res.BytesWritten != wantFileSize {
		t.Fatalf("agent.Restore result = %+v, want 1 file and %d bytes", res, wantFileSize)
	}

	restoredPath := filepath.Join(restoreDir, "bigdisk.img")
	rf, err := os.Open(restoredPath)
	if err != nil {
		t.Fatalf("open restored file: %v", err)
	}
	defer rf.Close()
	gotHash := sha256.New()
	gotSize, err := io.Copy(gotHash, rf)
	if err != nil {
		t.Fatalf("hash restored file: %v", err)
	}
	if gotSize != wantFileSize {
		t.Fatalf("restored file size = %d, want %d", gotSize, wantFileSize)
	}
	if gotSum := hex.EncodeToString(gotHash.Sum(nil)); gotSum != wantContentSum {
		t.Fatalf("restored file SHA-256 = %s, want %s", gotSum, wantContentSum)
	}

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("4M-entry (>128 MiB .didx) upload + push + pull + verify + restore passed in %s; post-GC HeapAlloc=%d MiB",
		time.Since(start).Round(time.Millisecond), ms.HeapAlloc>>20)
	if ms.HeapAlloc > heapBound {
		t.Fatalf("post-GC HeapAlloc %d MiB exceeded fixed %d MiB bound", ms.HeapAlloc>>20, heapBound>>20)
	}
}

func receivingServerForStore(t *testing.T, storeName, dir string) (*httptest.Server, *Client, string, int) {
	t.Helper()
	mgr := ds.NewTestManager(ds.TestConfig(storeName, dir))
	sessions := session.NewSessionManager(mgr)
	t.Cleanup(sessions.Close)
	mux := http.NewServeMux()
	backupapi.NewHandler(sessions, mgr).RegisterRoutes(mux)
	readerapi.NewHandler(mgr).RegisterRoutes(mux)
	mux.HandleFunc("/api/datastores/"+storeName+"/content", func(w http.ResponseWriter, r *http.Request) {
		groups, err := ds.ListContent(dir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "data": groups})
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	}))
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	return srv, NewClient(u.Hostname(), port, "", "", 0, true), u.Hostname(), port
}
