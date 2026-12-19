package reader

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	backupapi "github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
)

// TestServerFinishAndReader_Scale20MillionFiles proves EBS-248 requirement 2 & 4:
// server session Finish (POST /api/backup/{sid}/finish) and reader manifest
// serving (GET /api/reader/{store}/{type}/{id}/{ts}) with 20,000,000 files
// stream index.json (~2.9 GiB) end to end, compute and verify its HMAC-SHA256
// signature, and keep both peak live heap and peak allocated heap strictly
// under a fixed 256 MiB bound.
func TestServerFinishAndReader_Scale20MillionFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 20M-file server Finish and reader scale test in -short mode")
	}

	const (
		totalFiles = 20_000_000
		heapBound  = 256 << 20 // 256 MiB fixed bound
		fakeCSum   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		fileSize   = 4136
	)

	start := time.Now()
	var (
		peakLiveHeap  atomic.Uint64
		peakAllocHeap atomic.Uint64
	)
	recordHeap := func(forceGC bool) {
		if forceGC {
			runtime.GC()
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		for {
			cur := peakAllocHeap.Load()
			if ms.HeapAlloc <= cur || peakAllocHeap.CompareAndSwap(cur, ms.HeapAlloc) {
				break
			}
		}
		if forceGC {
			for {
				cur := peakLiveHeap.Load()
				if ms.HeapAlloc <= cur || peakLiveHeap.CompareAndSwap(cur, ms.HeapAlloc) {
					break
				}
			}
		}
	}

	stopSampler := make(chan struct{})
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		tk := time.NewTicker(250 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopSampler:
				return
			case <-tk.C:
				recordHeap(false)
			}
		}
	}()
	defer func() {
		close(stopSampler)
		<-samplerDone
	}()

	dir := t.TempDir()
	mgr := ds.NewTestManager(ds.TestConfig("scale20m", dir))
	sm := session.NewSessionManager(mgr)
	defer sm.Close()

	// Stream 20,000,000 synthetic ManifestFile entries into FinishStream
	// without creating 20,000,000 filesystem inodes.
	sm.SetFinishFileSourceForTest(func(string) func(emit func(chunkfmt.ManifestFile) error) error {
		return func(emit func(chunkfmt.ManifestFile) error) error {
			buf := make([]byte, 0, 32)
			for i := 0; i < totalFiles; i++ {
				buf = append(buf[:0], "f_"...)
				buf = strconv.AppendInt(buf, int64(i), 10)
				buf = append(buf, ".didx"...)
				if err := emit(chunkfmt.ManifestFile{
					Filename: string(buf),
					Size:     fileSize,
					CSum:     fakeCSum,
				}); err != nil {
					return err
				}
			}
			return nil
		}
	})

	mux := http.NewServeMux()
	backupapi.NewHandler(sm, mgr).RegisterRoutes(mux)
	NewHandler(mgr).RegisterRoutes(mux)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, auth.WithUser(r, &auth.User{ID: "admin-test", Role: "admin"}))
	}))
	defer srv.Close()

	bt := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	ts := bt.Format("2006-01-02T15:04:05Z")
	sess, err := sm.Create("scale20m", "host", "box20m", bt)
	if err != nil {
		t.Fatalf("Create session: %v", err)
	}
	sess.PathFormat = chunkfmt.PathFormatEscaped
	sess.IncrChunks()

	// Phase 1: POST /api/backup/{sid}/finish streams build + sign + write + HTTP reply.
	recordHeap(true)
	p1Start := time.Now()
	finResp, err := srv.Client().Post(srv.URL+"/api/backup/"+sess.ID+"/finish", "", nil)
	if err != nil {
		t.Fatalf("POST /finish: %v", err)
	}
	if finResp.StatusCode != http.StatusOK {
		finResp.Body.Close()
		t.Fatalf("POST /finish status = %d, want 200", finResp.StatusCode)
	}
	finCount, finManifest, err := countStreamedEnvelopeManifest(bufio.NewReaderSize(finResp.Body, 64<<10))
	finResp.Body.Close()
	if err != nil {
		t.Fatalf("parse streamed /finish reply: %v", err)
	}
	if finCount != totalFiles {
		t.Fatalf("/finish streamed %d files, want %d", finCount, totalFiles)
	}
	if finManifest.Signature == "" || finManifest.TotalSize != int64(totalFiles)*fileSize {
		t.Fatalf("/finish manifest summary unexpected: sig=%q total_size=%d", finManifest.Signature, finManifest.TotalSize)
	}
	recordHeap(true)
	fi, err := os.Stat(filepath.Join(dir, "host", "box20m", ts, "index.json"))
	if err != nil {
		t.Fatalf("stat index.json: %v", err)
	}
	t.Logf("Phase 1 (Finish 20M files): %s, index.json=%.2f GiB, peakLive=%d MiB, peakAlloc=%d MiB",
		time.Since(p1Start).Round(time.Millisecond),
		float64(fi.Size())/float64(1<<30),
		peakLiveHeap.Load()>>20, peakAllocHeap.Load()>>20)

	// Phase 2: GET /api/reader/scale20m/host/box20m/{ts} stream-verifies HMAC and serves 20M files.
	p2Start := time.Now()
	readResp, err := srv.Client().Get(srv.URL + "/api/reader/scale20m/host/box20m/" + ts)
	if err != nil {
		t.Fatalf("GET /api/reader manifest: %v", err)
	}
	if readResp.StatusCode != http.StatusOK {
		readResp.Body.Close()
		t.Fatalf("GET /api/reader manifest status = %d, want 200", readResp.StatusCode)
	}
	readCount, readManifest, err := countStreamedEnvelopeManifest(bufio.NewReaderSize(readResp.Body, 64<<10))
	readResp.Body.Close()
	if err != nil {
		t.Fatalf("parse streamed reader reply: %v", err)
	}
	if readCount != totalFiles {
		t.Fatalf("reader streamed %d files, want %d", readCount, totalFiles)
	}
	if readManifest.Signature != finManifest.Signature || readManifest.TotalSize != int64(totalFiles)*fileSize {
		t.Fatalf("reader manifest mismatch: got sig=%q total=%d", readManifest.Signature, readManifest.TotalSize)
	}
	recordHeap(true)

	t.Logf("Phase 2 (Reader verify+stream 20M files): %s; total=%s; peakLive=%d MiB; peakAlloc=%d MiB (bound=%d MiB)",
		time.Since(p2Start).Round(time.Millisecond),
		time.Since(start).Round(time.Millisecond),
		peakLiveHeap.Load()>>20, peakAllocHeap.Load()>>20, heapBound>>20)

	if peakLiveHeap.Load() > heapBound {
		t.Fatalf("peak live heap %d MiB exceeded fixed %d MiB bound", peakLiveHeap.Load()>>20, heapBound>>20)
	}
	if peakAllocHeap.Load() > heapBound {
		t.Fatalf("peak alloc heap %d MiB exceeded fixed %d MiB bound", peakAllocHeap.Load()>>20, heapBound>>20)
	}
}

func countStreamedEnvelopeManifest(r *bufio.Reader) (int64, *chunkfmt.Manifest, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return 0, nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return 0, nil, fmt.Errorf("expected envelope object")
	}
	var (
		success bool
		count   int64
		m       chunkfmt.Manifest
	)
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return 0, nil, err
		}
		key, ok := ktok.(string)
		if !ok {
			return 0, nil, fmt.Errorf("expected key")
		}
		switch key {
		case "success":
			if err := dec.Decode(&success); err != nil {
				return 0, nil, err
			}
		case "data":
			dtok, err := dec.Token()
			if err != nil {
				return 0, nil, err
			}
			if d, ok := dtok.(json.Delim); !ok || d != '{' {
				return 0, nil, fmt.Errorf("expected manifest object")
			}
			for dec.More() {
				mktok, err := dec.Token()
				if err != nil {
					return 0, nil, err
				}
				mkey := mktok.(string)
				switch mkey {
				case "backup_type":
					err = dec.Decode(&m.BackupType)
				case "backup_id":
					err = dec.Decode(&m.BackupID)
				case "backup_time":
					err = dec.Decode(&m.BackupTime)
				case "chunk_count":
					err = dec.Decode(&m.ChunkCount)
				case "total_size":
					err = dec.Decode(&m.TotalSize)
				case "created_at":
					err = dec.Decode(&m.CreatedAt)
				case "signature":
					err = dec.Decode(&m.Signature)
				case "key_fingerprint":
					err = dec.Decode(&m.KeyFingerprint)
				case "encrypted":
					err = dec.Decode(&m.Encrypted)
				case "path_format":
					err = dec.Decode(&m.PathFormat)
				case "files":
					ftok, ferr := dec.Token()
					if ferr != nil {
						return 0, nil, ferr
					}
					if ftok == nil {
						continue
					}
					if d, ok := ftok.(json.Delim); !ok || d != '[' {
						return 0, nil, fmt.Errorf("expected files array")
					}
					for dec.More() {
						var mf chunkfmt.ManifestFile
						if err := dec.Decode(&mf); err != nil {
							return 0, nil, err
						}
						count++
					}
					_, err = dec.Token() // ']'
				default:
					var discard json.RawMessage
					err = dec.Decode(&discard)
				}
				if err != nil {
					return 0, nil, err
				}
			}
			if _, err := dec.Token(); err != nil { // '}'
				return 0, nil, err
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return 0, nil, err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // '}'
		return 0, nil, err
	}
	if !success {
		return 0, nil, fmt.Errorf("envelope success=false")
	}
	return count, &m, nil
}
