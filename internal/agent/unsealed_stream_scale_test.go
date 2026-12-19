package agent

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// TestUnsealedStream_EndToEndRestoreCheckAndDryRun exercises the O(1)-RAM
// streaming unsealed Restore, Check, and DryRunRestore paths with artificially
// tiny spill thresholds so every external sorter, LSM disk map, multi-part
// metadata reader, and streaming manifest verifier spills to disk.
func TestUnsealedStream_EndToEndRestoreCheckAndDryRun(t *testing.T) {
	oldPathBytes := pathSortRunBytes
	oldPieceCap := pieceSortRunCap
	oldSetCap := diskPathSetMemCap
	oldStatCap := diskStatMapMemCap
	oldMetaPart := metaPartSize
	oldJSONCap := jsonResponseCap
	pathSortRunBytes = 256
	pieceSortRunCap = 8
	diskPathSetMemCap = 4
	diskStatMapMemCap = 4
	metaPartSize = 512
	jsonResponseCap = 256 // prove streaming manifest exceeds generic JSON cap
	defer func() {
		pathSortRunBytes = oldPathBytes
		pieceSortRunCap = oldPieceCap
		diskPathSetMemCap = oldSetCap
		diskStatMapMemCap = oldStatCap
		metaPartSize = oldMetaPart
		jsonResponseCap = oldJSONCap
	}()

	var mk chunkfmt.MasterKey
	for i := range mk {
		mk[i] = byte(i*3 + 11)
	}

	bt := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	ts := bt.Format(time.RFC3339)

	chunks := map[string][]byte{}
	putChunk := func(data []byte) (string, []byte, string) {
		sum := sha256.Sum256(data)
		dig := hex.EncodeToString(sum[:])
		chunks[dig] = append([]byte(nil), data...)
		var idxBuf bytes.Buffer
		if err := chunkfmt.WriteDynamicIndex(&idxBuf, []chunkfmt.DynamicEntry{{
			EndOffset: uint64(len(data)),
			Digest:    sum,
		}}); err != nil {
			t.Fatal(err)
		}
		didx := idxBuf.Bytes()
		dsum := sha256.Sum256(didx)
		return dig, didx, hex.EncodeToString(dsum[:])
	}

	_, didxShared, csumShared := putChunk([]byte("shared-hardlink-body"))
	_, didxDiff, csumDiff := putChunk([]byte("different-follower-body"))
	_, didxPlain, csumPlain := putChunk([]byte("plain-file-body"))

	files := map[string][]byte{}
	var mFiles []chunkfmt.ManifestFile
	var metaEntries []metaEntry
	addDir := func(p string) {
		metaEntries = append(metaEntries, metaEntry{Path: p, Kind: kindDir, Mode: unixModeOnly(0o755)})
	}
	addFile := func(rel string, didx []byte, csum string, hard string) {
		fn := encodeIndexName(rel)
		files[fn] = didx
		mFiles = append(mFiles, chunkfmt.ManifestFile{Filename: fn, Size: int64(len(didx)), CSum: csum})
		metaEntries = append(metaEntries, metaEntry{Path: rel, Kind: kindFile, Mode: unixModeOnly(0o644), Hard: hard})
	}

	addDir("docs")
	addDir("links")
	// 30 normal files so sorters spill across multiple runs.
	for i := 0; i < 30; i++ {
		addFile(fmt.Sprintf("docs/f_%03d.txt", i), didxPlain, csumPlain, "")
	}
	// Multi-hop hard-link chain: c -> b -> a, plus differing-index follower d -> a.
	addFile("links/a.txt", didxShared, csumShared, "")
	addFile("links/b.txt", didxShared, csumShared, "links/a.txt")
	addFile("links/c.txt", didxShared, csumShared, "links/b.txt")
	addFile("links/d.txt", didxDiff, csumDiff, "links/a.txt")
	if runtime.GOOS != "windows" {
		metaEntries = append(metaEntries, metaEntry{Path: "links/sym", Kind: kindLink, Target: "a.txt"})
	}

	metaParts, err := encodeMeta(runtime.GOOS, metaEntries)
	if err != nil {
		t.Fatal(err)
	}
	for i, part := range metaParts {
		name := metaPartName(i)
		sum := sha256.Sum256(part)
		files[name] = part
		mFiles = append(mFiles, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(part)),
			CSum:     hex.EncodeToString(sum[:]),
		})
	}

	m := chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   "unsealed-box",
		BackupTime: bt,
		Files:      mFiles,
		ChunkCount: int64(len(chunks)),
		TotalSize:  1234,
		CreatedAt:  bt,
		Encrypted:  true,
		PathFormat: chunkfmt.PathFormatEscaped,
	}
	if err := chunkfmt.SignManifestStruct(&m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	rawIndexJSON, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	files["index.json"] = rawIndexJSON

	var checkReports []CheckReport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
			var rep CheckReport
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			checkReports = append(checkReports, rep)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":true,"data":{"recorded":true}}`)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/reader/ds/")
		if strings.HasPrefix(rest, "chunk/") {
			if data, ok := chunks[strings.TrimPrefix(rest, "chunk/")]; ok {
				_, _ = w.Write(data)
				return
			}
			http.NotFound(w, r)
			return
		}
		prefix := "host/unsealed-box/" + ts
		if rest == prefix {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": &m})
			return
		}
		if strings.HasPrefix(rest, prefix+"/") {
			name := strings.TrimPrefix(rest, prefix+"/")
			if data, ok := files[name]; ok {
				_, _ = w.Write(data)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	origClient := newRestoreClient
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		return &client{baseURL: srv.URL, token: token, http: srv.Client()}
	}
	defer func() { newRestoreClient = origClient }()

	cfg := Config{
		Host:         "127.0.0.1",
		Port:         80,
		Datastore:    "ds",
		BackupID:     "unsealed-box",
		MasterKey:    mk[:],
		AllowPrivate: true,
	}

	// 1. Streaming Restore.
	dest := filepath.Join(t.TempDir(), "restore")
	res, err := Restore(cfg, ts, dest, nil)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if res.Files != 34 || res.HardLinks != 2 || !res.HasMetadata || !res.Verified {
		t.Fatalf("RestoreResult = %+v, want Files=34 HardLinks=2 HasMetadata=true Verified=true", res)
	}
	fiA, err := os.Stat(filepath.Join(dest, "links", "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	fiB, err := os.Stat(filepath.Join(dest, "links", "b.txt"))
	if err != nil {
		t.Fatal(err)
	}
	fiC, err := os.Stat(filepath.Join(dest, "links", "c.txt"))
	if err != nil {
		t.Fatal(err)
	}
	fiD, err := os.Stat(filepath.Join(dest, "links", "d.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fiA, fiB) || !os.SameFile(fiA, fiC) {
		t.Fatalf("hard-link chain a/b/c not linked on disk")
	}
	if os.SameFile(fiA, fiD) {
		t.Fatalf("differing-index follower d.txt was incorrectly hard-linked to a.txt")
	}
	gotD, err := os.ReadFile(filepath.Join(dest, "links", "d.txt"))
	if err != nil || string(gotD) != "different-follower-body" {
		t.Fatalf("d.txt = %q (%v)", gotD, err)
	}
	if runtime.GOOS != "windows" {
		target, err := os.Readlink(filepath.Join(dest, "links", "sym"))
		if err != nil || target != "a.txt" {
			t.Fatalf("symlink = %q (%v), want a.txt", target, err)
		}
	}

	// 2. Streaming Check.
	scratch := filepath.Join(t.TempDir(), "scratch")
	cres, err := Check(cfg, CheckOptions{BackupTime: ts, Scratch: scratch}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if cres.Outcome != DryRunAllCameBack || cres.FilesTotal != 34 || cres.FilesChecked != 34 || cres.FailedCount != 0 {
		t.Fatalf("CheckResult = %+v", cres)
	}
	if len(checkReports) != 1 || checkReports[0].Outcome != DryRunAllCameBack {
		t.Fatalf("checkReports = %+v", checkReports)
	}

	// 3. Streaming DryRunRestore (full and sampled).
	c := &client{baseURL: srv.URL, http: srv.Client()}
	dres, err := DryRunRestore(c, DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   "unsealed-box",
		BackupTime: ts,
		MasterKey:  mk[:],
	})
	if err != nil {
		t.Fatalf("DryRunRestore full: %v", err)
	}
	if dres.Outcome != DryRunAllCameBack || dres.FilesTotal != 34 || dres.FilesChecked != 34 {
		t.Fatalf("DryRunResult full = %+v", dres)
	}
	sres, err := DryRunRestore(c, DryRunOptions{
		Datastore:       "ds",
		BackupType:      "host",
		BackupID:        "unsealed-box",
		BackupTime:      ts,
		MasterKey:       mk[:],
		SampleOverBytes: 1,
		SampleFiles:     5,
		SampleSeed:      42,
	})
	if err != nil {
		t.Fatalf("DryRunRestore sample: %v", err)
	}
	if sres.Outcome != DryRunAllCameBack || !sres.Sample || sres.FilesChecked != 5 || sres.FilesTotal != 34 {
		t.Fatalf("DryRunResult sample = %+v", sres)
	}
}

type funcRoundTripper func(*http.Request) (*http.Response, error)

func (f funcRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestUnsealedRestore_Scale20MillionFiles proves EBS-248 requirement 2:
// restoring a normal (unsealed) backup with 20,000,000 small files from a
// synthetic server streams the manifest (~2.5 GiB JSON), HMAC-verifies it,
// streams multi-part metadata (20,001,000 entries), validates and plans via
// external merge-sorts, runs precheck + collision check + folder creation,
// and streams through all 20,000,000 file restores with peak live heap under
// a fixed 256 MiB bound.
func TestUnsealedRestore_Scale20MillionFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 20M-file normal backup restore scale test in -short mode")
	}

	const (
		numDirs    = 1_000
		perDir     = 20_000
		totalFiles = numDirs * perDir // 20,000,000
		heapBound  = 256 << 20        // 256 MiB fixed bound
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

	var mk chunkfmt.MasterKey
	for i := range mk {
		mk[i] = byte(i*5 + 17)
	}
	hmacKey := mk.HMACKey()
	bt := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	ts := bt.Format(time.RFC3339)

	// One shared small file chunk + pre-encoded .didx reused across all 20M files.
	payload := []byte("ebs248\n")
	payloadSum := sha256.Sum256(payload)
	payloadDig := hex.EncodeToString(payloadSum[:])
	var idxBuf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&idxBuf, []chunkfmt.DynamicEntry{{
		EndOffset: uint64(len(payload)),
		Digest:    payloadSum,
	}}); err != nil {
		t.Fatal(err)
	}
	didxBytes := idxBuf.Bytes()
	didxSum := sha256.Sum256(didxBytes)
	didxCSum := hex.EncodeToString(didxSum[:])
	didxSizeStr := strconv.Itoa(len(didxBytes))

	// 1. Build multi-part compressed metadata blobs on disk for all 1,000 dirs + 20,000,000 files.
	metaDir := t.TempDir()
	type metaPartInfo struct {
		name string
		path string
		size int64
		csum string
	}
	var metaParts []metaPartInfo
	mw, err := newMetaStreamWriter(metaHeader{OS: runtime.GOOS}, func(partIdx int, partData []byte) error {
		name := metaPartName(partIdx)
		p := filepath.Join(metaDir, name)
		if err := os.WriteFile(p, partData, 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256(partData)
		metaParts = append(metaParts, metaPartInfo{
			name: name,
			path: p,
			size: int64(len(partData)),
			csum: hex.EncodeToString(sum[:]),
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	dirMode := unixModeOnly(0o755)
	fileMode := unixModeOnly(0o644)
	for d := 0; d < numDirs; d++ {
		if err := mw.WriteEntry(metaEntry{
			Path: fmt.Sprintf("d%03d", d),
			Kind: kindDir,
			Mode: dirMode,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Fast zero-alloc path formatter: "d000/f00000000" (14 bytes).
	var pBuf [14]byte
	copy(pBuf[:], "d000/f00000000")
	for i := 0; i < totalFiles; i++ {
		d := i / perDir
		pBuf[1] = byte('0' + (d/100)%10)
		pBuf[2] = byte('0' + (d/10)%10)
		pBuf[3] = byte('0' + d%10)
		v := i
		for pos := 13; pos >= 6; pos-- {
			pBuf[pos] = byte('0' + v%10)
			v /= 10
		}
		if err := mw.WriteEntry(metaEntry{
			Path: string(pBuf[:]),
			Kind: kindFile,
			Mode: fileMode,
		}); err != nil {
			t.Fatal(err)
		}
		if i > 0 && i%5_000_000 == 0 {
			recordHeap(true)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	recordHeap(true)
	t.Logf("[%v] built %d metadata part(s) for %d entries; peakLive=%.1f MiB",
		time.Since(start).Round(time.Millisecond), len(metaParts), totalFiles+numDirs, float64(peakLiveHeap.Load())/(1<<20))

	// Helper that streams the exact canonical manifest JSON into w (either into
	// HMAC for signing or into the synthetic HTTP response pipe).
	btJSON, _ := json.Marshal(bt)
	writeManifestBody := func(w io.Writer, sig, fp string) error {
		bw := bufio.NewWriterSize(w, 256<<10)
		if _, err := bw.WriteString(`{"backup_type":"host","backup_id":"scale20m","backup_time":`); err != nil {
			return err
		}
		if _, err := bw.Write(btJSON); err != nil {
			return err
		}
		if _, err := bw.WriteString(`,"files":[`); err != nil {
			return err
		}
		// Fast zero-alloc encoded filename: "d000__f00000000.didx" (20 bytes).
		var fBuf [20]byte
		copy(fBuf[:], "d000__f00000000.didx")
		entrySuffix := `","size":` + didxSizeStr + `,"csum":"` + didxCSum + `"}`
		for i := 0; i < totalFiles; i++ {
			if i > 0 {
				if err := bw.WriteByte(','); err != nil {
					return err
				}
			}
			d := i / perDir
			fBuf[1] = byte('0' + (d/100)%10)
			fBuf[2] = byte('0' + (d/10)%10)
			fBuf[3] = byte('0' + d%10)
			v := i
			for pos := 14; pos >= 7; pos-- {
				fBuf[pos] = byte('0' + v%10)
				v /= 10
			}
			if _, err := bw.WriteString(`{"filename":"`); err != nil {
				return err
			}
			if _, err := bw.Write(fBuf[:]); err != nil {
				return err
			}
			if _, err := bw.WriteString(entrySuffix); err != nil {
				return err
			}
		}
		for _, mp := range metaParts {
			if _, err := fmt.Fprintf(bw, `,{"filename":%q,"size":%d,"csum":%q}`, mp.name, mp.size, mp.csum); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(bw, `],"chunk_count":1,"total_size":%d,"created_at":`, int64(totalFiles)*int64(len(payload))); err != nil {
			return err
		}
		if _, err := bw.Write(btJSON); err != nil {
			return err
		}
		if sig != "" {
			if _, err := fmt.Fprintf(bw, `,"signature":%q,"key_fingerprint":%q`, sig, fp); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(bw, `,"encrypted":true,"path_format":%d}`, chunkfmt.PathFormatEscaped); err != nil {
			return err
		}
		return bw.Flush()
	}

	// 2. Compute genuine HMAC-SHA256 signature over the 20,000,000-file manifest in O(1) RAM.
	mac := hmac.New(sha256.New, hmacKey[:])
	if err := writeManifestBody(mac, "", ""); err != nil {
		t.Fatal(err)
	}
	manifestSig := hex.EncodeToString(mac.Sum(nil))
	manifestFP := chunkfmt.KeyFingerprint(hmacKey)
	recordHeap(true)
	t.Logf("[%v] signed 20M-file manifest; peakLive=%.1f MiB",
		time.Since(start).Round(time.Millisecond), float64(peakLiveHeap.Load())/(1<<20))

	// 3. Synthetic HTTP RoundTripper serving the 20M-file streaming manifest,
	// metadata parts from disk, .didx files, and chunk data.
	metaPartByName := make(map[string]string, len(metaParts))
	for _, mp := range metaParts {
		metaPartByName[mp.name] = mp.path
	}
	snapPrefix := "/api/reader/ds/host/scale20m/" + ts
	chunkURL := "/api/reader/ds/chunk/" + payloadDig

	rt := funcRoundTripper(func(req *http.Request) (*http.Response, error) {
		p := req.URL.Path
		switch {
		case p == snapPrefix:
			pr, pw := io.Pipe()
			go func() {
				var err error
				if _, err = io.WriteString(pw, `{"success":true,"data":`); err == nil {
					if err = writeManifestBody(pw, manifestSig, manifestFP); err == nil {
						_, err = io.WriteString(pw, `}`)
					}
				}
				_ = pw.CloseWithError(err)
			}()
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       pr,
				Request:    req,
			}, nil
		case p == chunkURL:
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{},
				Body:       io.NopCloser(bytes.NewReader(payload)),
				Request:    req,
			}, nil
		case strings.HasPrefix(p, snapPrefix+"/"):
			name := strings.TrimPrefix(p, snapPrefix+"/")
			if mpPath, ok := metaPartByName[name]; ok {
				f, ferr := os.Open(mpPath)
				if ferr != nil {
					return nil, ferr
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Status:     "200 OK",
					Header:     http.Header{},
					Body:       f,
					Request:    req,
				}, nil
			}
			if strings.HasSuffix(name, ".didx") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Status:     "200 OK",
					Header:     http.Header{},
					Body:       io.NopCloser(bytes.NewReader(didxBytes)),
					Request:    req,
				}, nil
			}
		}
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Status:     "404 Not Found",
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("not found")),
			Request:    req,
		}, nil
	})

	origClient := newRestoreClient
	newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		return &client{baseURL: "http://synthetic.local", token: token, http: &http.Client{Transport: rt}}
	}
	defer func() { newRestoreClient = origClient }()

	// Write real files to disk for the first 100 and last 100 files, and stream
	// the middle files through writeChunks(io.Discard, entries, fetch) so all
	// 20,000,000 .didx fetches, SHA-256 index checks, chunk fetches, and chunk
	// SHA-256 checks execute without 20,000,000 APFS fsyncs.
	origWrite := unsealedWriteRestoredFile
	var wroteCount int64
	unsealedWriteRestoredFile = func(root *os.Root, rel string, before os.FileInfo, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error), me *metaEntry, pol metaPolicy, overwrite bool, res *RestoreResult) (int64, error) {
		idx := wroteCount
		wroteCount++
		if idx%2_000_000 == 0 {
			recordHeap(true)
		}
		if idx < 100 || idx >= totalFiles-100 {
			return origWrite(root, rel, before, entries, fetch, me, pol, overwrite, res)
		}
		return writeChunks(io.Discard, entries, fetch)
	}
	defer func() { unsealedWriteRestoredFile = origWrite }()

	dest := filepath.Join(t.TempDir(), "dest")
	res, err := Restore(Config{
		Host:         "127.0.0.1",
		Port:         80,
		Datastore:    "ds",
		BackupID:     "scale20m",
		MasterKey:    mk[:],
		AllowPrivate: true,
	}, ts, dest, nil)
	if err != nil {
		t.Fatalf("Restore(20M files): %v", err)
	}
	recordHeap(true)

	wantBytes := int64(totalFiles) * int64(len(payload))
	if res.Files != totalFiles || res.BytesWritten != wantBytes || res.Folders != numDirs || !res.HasMetadata || !res.Verified {
		t.Fatalf("RestoreResult = %+v, want Files=%d BytesWritten=%d Folders=%d HasMetadata=true Verified=true",
			res, totalFiles, wantBytes, numDirs)
	}
	// Verify boundary files actually landed on disk with exact contents.
	for _, rel := range []string{"d000/f00000000", "d000/f00000099", "d999/f19999900", "d999/f19999999"} {
		got, rerr := os.ReadFile(filepath.Join(dest, filepath.FromSlash(rel)))
		if rerr != nil || !bytes.Equal(got, payload) {
			t.Fatalf("boundary file %s = %q (%v), want %q", rel, got, rerr, payload)
		}
	}

	liveMiB := float64(peakLiveHeap.Load()) / (1 << 20)
	allocMiB := float64(peakAllocHeap.Load()) / (1 << 20)
	t.Logf("restored %d normal files (%d folders, %d bytes) in %v; peakLiveHeap=%.1f MiB, peakAllocHeap=%.1f MiB (bound=%d MiB)",
		res.Files, res.Folders, res.BytesWritten, time.Since(start).Round(time.Millisecond),
		liveMiB, allocMiB, heapBound/(1<<20))
	if peakLiveHeap.Load() > heapBound {
		t.Fatalf("peak live heap %d bytes (%.1f MiB) exceeded bound %d bytes (%d MiB)",
			peakLiveHeap.Load(), liveMiB, heapBound, heapBound/(1<<20))
	}
}
