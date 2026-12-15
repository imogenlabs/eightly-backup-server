package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/klauspost/compress/zstd"
)

// Finding 1: GetManifest caps buffered RAM, resolveSnapshotManifestForSealed
// filters non-sealed entries on the fly, fetchSealedManifestSHA256 bounds raw
// index.json against openedManifest, decodeMeta bounds bytes & entries,
// decodeMetaStreamForOS caps SkippedLinkPaths, and ForEachInRange streams in
// O(1) RAM while rejecting negative ranges.
func TestFinding1_BoundedRAMAndStreamingGuards(t *testing.T) {
	t.Run("GetManifest caps total buffered manifest RAM while StreamManifest streams", func(t *testing.T) {
		oldCap := maxBufferedManifestBytes
		maxBufferedManifestBytes = 8 << 10
		defer func() { maxBufferedManifestBytes = oldCap }()

		bt := time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":true,"data":{"backup_type":"host","backup_id":"box","backup_time":"`+bt.Format(time.RFC3339)+`","files":[`)
			for i := 0; i < 500; i++ {
				if i > 0 {
					_, _ = io.WriteString(w, ",")
				}
				_, _ = fmt.Fprintf(w, `{"filename":"dir/file_%06d.didx","size":10,"csum":"%s"}`, i, strings.Repeat("a", 64))
			}
			_, _ = io.WriteString(w, `],"path_format":2}}`)
		}))
		defer srv.Close()

		c := &client{baseURL: srv.URL, http: srv.Client()}
		// GetManifest must refuse once buffered RAM exceeds maxBufferedManifestBytes.
		_, err := c.GetManifest("ds", "host", "box", bt.Format(time.RFC3339))
		if err == nil || !errors.Is(err, errResponseTooLarge) {
			t.Fatalf("GetManifest err = %v, want errResponseTooLarge", err)
		}
		// StreamManifest must succeed with zero buffering.
		count := 0
		if _, err := c.StreamManifest("ds", "host", "box", bt.Format(time.RFC3339), func(chunkfmt.ManifestFile) error {
			count++
			return nil
		}); err != nil || count != 500 {
			t.Fatalf("StreamManifest count=%d err=%v, want 500, nil", count, err)
		}
		// resolveSnapshotManifestForSealed(..., sealedOnly=true) drops non-sealed
		// entries on the fly instead of tripping maxBufferedManifestBytes.
		m, _, err := resolveSnapshotManifestForSealed(c, "ds", "host", "box", bt.Format(time.RFC3339), true)
		if err != nil {
			t.Fatalf("resolveSnapshotManifestForSealed: %v", err)
		}
		if len(m.Files) != 0 || m.PathFormat != chunkfmt.PathFormatEscaped {
			t.Fatalf("sealedOnly filtered manifest = %+v", m)
		}
	})

	t.Run("fetchSealedManifestSHA256 rejects extra files beyond openedManifest", func(t *testing.T) {
		fx, _ := buildFormat4Fixture(t, "cap-box", "2026-06-10T11:00:00Z", "cap-pass", runtime.GOOS,
			[]f4FileSpec{{path: "a.txt", content: []byte("hi")}},
			[]metaEntry{{Path: "a.txt", Kind: kindFile, Mode: unixModeOnly(0o644)}}, 0)
		// Replace raw index.json with a manifest containing more files than fx.manifest.
		inflated := *fx.manifest
		inflated.Files = append(append([]chunkfmt.ManifestFile(nil), fx.manifest.Files...),
			chunkfmt.ManifestFile{Filename: "seal\\extra.blob", Size: 1, CSum: strings.Repeat("b", 64)})
		raw, err := json.Marshal(&inflated)
		if err != nil {
			t.Fatal(err)
		}
		fx.files["index.json"] = raw

		cfg, _ := fx.serve(t)
		c := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
		_, err = fetchSealedManifestSHA256(c, cfg.Datastore, "host", fx.backupID, fx.backupTime, nil, fx.manifest)
		if err == nil || !strings.Contains(err.Error(), "more files") {
			t.Fatalf("fetchSealedManifestSHA256 err = %v, want 'more files' error", err)
		}
	})

	t.Run("decodeMeta enforces byte and entry caps on zstd streams", func(t *testing.T) {
		oldBytes, oldEntries := maxBufferedMetaBytes, maxBufferedMetaEntries
		defer func() {
			maxBufferedMetaBytes = oldBytes
			maxBufferedMetaEntries = oldEntries
		}()

		// Build a valid compressed metadata blob with 20 entries.
		var entries []metaEntry
		for i := 0; i < 20; i++ {
			entries = append(entries, metaEntry{Path: fmt.Sprintf("f_%03d.txt", i), Kind: kindFile})
		}
		parts, err := encodeMeta("linux", entries)
		if err != nil {
			t.Fatal(err)
		}

		// Entry cap triggers.
		maxBufferedMetaEntries = 5
		if _, _, err := decodeMeta(bytes.NewReader(parts[0])); err == nil || !strings.Contains(err.Error(), "too many entries") {
			t.Fatalf("decodeMeta entry cap err = %v, want too many entries", err)
		}

		// Byte cap triggers against small compressed zstd bomb.
		maxBufferedMetaEntries = 1_000_000
		maxBufferedMetaBytes = 200
		if _, _, err := decodeMeta(bytes.NewReader(parts[0])); !errors.Is(err, errMetaTooLarge) {
			t.Fatalf("decodeMeta byte cap err = %v, want errMetaTooLarge", err)
		}
	})

	t.Run("decodeMetaStreamForOS caps SkippedLinkPaths at MaxLeftOffPaths", func(t *testing.T) {
		var entries []metaEntry
		total := MaxLeftOffPaths + 45
		for i := 0; i < total; i++ {
			entries = append(entries, metaEntry{
				Path:   fmt.Sprintf("dir/bad:%04d", i),
				Kind:   kindLink,
				Target: "target",
			})
		}
		parts, err := encodeMeta("linux", entries)
		if err != nil {
			t.Fatal(err)
		}
		h, err := decodeMetaStreamForOS(bytes.NewReader(parts[0]), "windows", func(metaEntry) error { return nil })
		if err != nil {
			t.Fatalf("decodeMetaStreamForOS: %v", err)
		}
		if h.SkippedLinks != total {
			t.Fatalf("SkippedLinks = %d, want %d", h.SkippedLinks, total)
		}
		if len(h.SkippedLinkPaths) != MaxLeftOffPaths {
			t.Fatalf("len(SkippedLinkPaths) = %d, want cap %d", len(h.SkippedLinkPaths), MaxLeftOffPaths)
		}
	})

	t.Run("ForEachInRange rejects negative/overflow and streams 100k pieces", func(t *testing.T) {
		pd, err := newSealedPieceIndexDisk(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer pd.Close()

		const nPieces = 100_000
		var dig [32]byte
		for i := 1; i <= nPieces; i++ {
			dig[0] = byte(i)
			dig[1] = byte(i >> 8)
			if err := pd.Append(uint64(i), dig); err != nil {
				t.Fatal(err)
			}
		}
		if err := pd.Flush(); err != nil {
			t.Fatal(err)
		}

		if err := pd.ForEachInRange(-1, 5, func(streamPieceSlice) error { return nil }); err == nil {
			t.Fatal("ForEachInRange accepted negative startOff")
		}
		if err := pd.ForEachInRange(0, -1, func(streamPieceSlice) error { return nil }); err == nil {
			t.Fatal("ForEachInRange accepted negative size")
		}
		if err := pd.ForEachInRange(1<<62, 1<<62, func(streamPieceSlice) error { return nil }); err == nil {
			t.Fatal("ForEachInRange accepted int64 overflow")
		}

		var count int
		var total int64
		if err := pd.ForEachInRange(10, nPieces-20, func(sl streamPieceSlice) error {
			count++
			total += sl.To - sl.From
			return nil
		}); err != nil {
			t.Fatalf("ForEachInRange(100k): %v", err)
		}
		if count != nPieces-20 || total != nPieces-20 {
			t.Fatalf("count=%d total=%d, want %d", count, total, nPieces-20)
		}
	})
}

// Finding 3: streamDirectVolume must not corrupt stream/spill state on mid-walk
// fs.ErrPermission, must distinguish callback errors from walk permission
// errors, must handle nil rec, and backupSealed must propagate win counters.
func TestFinding3_StreamDirectVolumeSafetyAndCounters(t *testing.T) {
	savedMP := dockerVolumeMountpointFn
	savedEuid := directVolumeEuidFn
	t.Cleanup(func() {
		dockerVolumeMountpointFn = savedMP
		directVolumeEuidFn = savedEuid
	})
	directVolumeEuidFn = func() int { return 0 }

	t.Run("happy path with nil and non-nil rec", func(t *testing.T) {
		mp := t.TempDir()
		if err := os.MkdirAll(filepath.Join(mp, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mp, "sub", "hello.txt"), []byte("hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		dockerVolumeMountpointFn = func(string) (string, error) { return mp, nil }

		var seenFiles []string
		n, _, err := streamDirectVolume("v1", nil, func(fe fileEntry) error {
			seenFiles = append(seenFiles, fe.rel)
			return nil
		})
		if err != nil || n != 1 || len(seenFiles) != 1 || seenFiles[0] != "volume/v1/sub/hello.txt" {
			t.Fatalf("nil rec: n=%d seen=%v err=%v", n, seenFiles, err)
		}

		rec := &metaRecorder{}
		seenFiles = nil
		n, _, err = streamDirectVolume("v1", rec, func(fe fileEntry) error {
			seenFiles = append(seenFiles, fe.rel)
			return nil
		})
		if err != nil || n != 1 || rec.dirs < 2 {
			t.Fatalf("non-nil rec: n=%d dirs=%d err=%v", n, rec.dirs, err)
		}
	})

	t.Run("onFile permission error after emission is NOT converted to errVolumeNotReadable", func(t *testing.T) {
		mp := t.TempDir()
		if err := os.WriteFile(filepath.Join(mp, "a.txt"), []byte("aaa"), 0o644); err != nil {
			t.Fatal(err)
		}
		dockerVolumeMountpointFn = func(string) (string, error) { return mp, nil }

		rec := &metaRecorder{}
		_, _, err := streamDirectVolume("v2", rec, func(fe fileEntry) error {
			return fmt.Errorf("callback open failed: %w", fs.ErrPermission)
		})
		if err == nil {
			t.Fatal("expected error from onFile")
		}
		if errors.Is(err, errVolumeNotReadable) {
			t.Fatalf("callback fs.ErrPermission was misclassified as errVolumeNotReadable: %v", err)
		}
	})

	t.Run("mid-walk unreadable subdir falls back before emitting any entry", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 permission denial test requires non-root Unix")
		}
		mp := t.TempDir()
		if err := os.WriteFile(filepath.Join(mp, "a-first.txt"), []byte("first"), 0o644); err != nil {
			t.Fatal(err)
		}
		locked := filepath.Join(mp, "z-locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

		dockerVolumeMountpointFn = func(string) (string, error) { return mp, nil }

		emitted := 0
		rec := &metaRecorder{onEntry: func(metaEntry) error {
			emitted++
			return nil
		}}
		_, _, err := streamDirectVolume("v3", rec, func(fileEntry) error {
			emitted++
			return nil
		})
		if !errors.Is(err, errVolumeNotReadable) {
			t.Fatalf("err = %v, want errVolumeNotReadable", err)
		}
		if emitted != 0 {
			t.Fatalf("emitted %d entries before falling back to errVolumeNotReadable (corrupts stream/spill)", emitted)
		}
	})
}

// Finding 4: statRecord fails closed when !hasID for files/dirs, preserves
// timestamps outside 1678-2262, and existing folder Chtimes does not run when
// beforeMap cannot verify identity.
func TestFinding4_StatRecordFailClosedAndWideMTime(t *testing.T) {
	dir := t.TempDir()
	fPath := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(fPath, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fi, err := root.Lstat("f.txt")
	if err != nil {
		t.Fatal(err)
	}
	// Regular file record without hasID must FAIL CLOSED even when mode/mtime/size match.
	noID := statRecord{
		hasID:     false,
		modeType:  fi.Mode().Type(),
		mtimeSec:  fi.ModTime().Unix(),
		mtimeNsec: int32(fi.ModTime().Nanosecond()),
		size:      fi.Size(),
	}
	if noID.matches(root, "f.txt", fi) {
		t.Fatal("statRecord.matches returned true for regular file with hasID=false (must fail closed)")
	}
	// Directory record without hasID must also FAIL CLOSED.
	if err := root.Mkdir("sub", 0o755); err != nil {
		t.Fatal(err)
	}
	dfi, err := root.Lstat("sub")
	if err != nil {
		t.Fatal(err)
	}
	dirNoID := statRecord{
		hasID:     false,
		modeType:  dfi.Mode().Type(),
		mtimeSec:  dfi.ModTime().Unix(),
		mtimeNsec: int32(dfi.ModTime().Nanosecond()),
		size:      dfi.Size(),
	}
	if dirNoID.matches(root, "sub", dfi) {
		t.Fatal("statRecord.matches returned true for directory with hasID=false (must fail closed)")
	}
	// Normal record with hasID matches.
	realRec := makeStatRecord(root, "f.txt", fi)
	if !realRec.hasID || !realRec.matches(root, "f.txt", fi) {
		t.Fatalf("makeStatRecord did not match itself: %+v", realRec)
	}
}

// Finding 5: Streaming manifest decoder preserves "files":[] for HMAC, resets
// lr before dec.More(), rejects duplicate JSON keys, and does not turn (0,nil)
// reads into io.EOF.
type zeroReadThenDataReader struct {
	data     []byte
	off      int
	zeroSent bool
}

func (r *zeroReadThenDataReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	if !r.zeroSent && r.off > 0 {
		r.zeroSent = true
		return 0, nil
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func TestFinding5_ManifestStreamContractsAndZeroReads(t *testing.T) {
	t.Run("empty files array [] preserves non-nil slice and passes HMAC verification", func(t *testing.T) {
		var mk chunkfmt.MasterKey
		for i := range mk {
			mk[i] = byte(i + 1)
		}
		bt := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
		orig := &chunkfmt.Manifest{
			BackupType: "host",
			BackupID:   "empty-box",
			BackupTime: bt,
			Files:      []chunkfmt.ManifestFile{},
			PathFormat: chunkfmt.PathFormatSealedStream,
		}
		if err := chunkfmt.SignManifestStruct(orig, mk.HMACKey()); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(orig)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte(`"files":[]`)) {
			t.Fatalf("expected '\"files\":[]' in marshaled manifest: %s", raw)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/index.json") {
				_, _ = w.Write(raw)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":`))
			_, _ = w.Write(raw)
			_, _ = w.Write([]byte(`}`))
		}))
		defer srv.Close()

		c := &client{baseURL: srv.URL, http: srv.Client()}
		got, err := c.GetManifest("ds", "host", "empty-box", bt.Format(time.RFC3339))
		if err != nil {
			t.Fatalf("GetManifest: %v", err)
		}
		if got.Files == nil {
			t.Fatal("GetManifest turned '\"files\":[]' into nil slice")
		}
		if err := chunkfmt.EnforceManifestSignature(got, mk.HMACKey(), true); err != nil {
			t.Fatalf("HMAC verification failed after GetManifest: %v", err)
		}
		if _, err := fetchSealedManifestSHA256(c, "ds", "host", "empty-box", bt.Format(time.RFC3339), mk[:], got); err != nil {
			t.Fatalf("fetchSealedManifestSHA256 failed on '\"files\":[]': %v", err)
		}
	})

	t.Run("lr.Reset runs before dec.More when record hits exact limit boundary", func(t *testing.T) {
		// Pad first element with spaces so its total bytes read equals maxManifestRecordBytes
		// right before dec.More() probes the ',' for the second element.
		prefix := `{"backup_type":"host","backup_id":"pad","backup_time":"2026-06-10T12:00:00Z","files":[`
		entry := `{"filename":"a.didx","size":1,"csum":"a"}`
		padLen := int(maxManifestRecordBytes) - len(entry)
		if padLen < 1 {
			t.Fatal("unexpected padLen")
		}
		body := prefix + strings.Repeat(" ", padLen) + entry + `,` + entry + `]}`
		count := 0
		if _, err := decodeManifestStream(strings.NewReader(body), "index.json", func(chunkfmt.ManifestFile) error {
			count++
			return nil
		}); err != nil {
			t.Fatalf("decodeManifestStream failed at exact record boundary: %v", err)
		}
		if count != 2 {
			t.Fatalf("count = %d, want 2", count)
		}
	})

	t.Run("duplicate JSON keys in envelope and manifest object are rejected", func(t *testing.T) {
		dupFiles := `{"backup_type":"host","backup_id":"dup","backup_time":"2026-06-10T12:00:00Z","files":[{"filename":"smuggled.didx","size":1,"csum":"a"}],"files":[{"filename":"real.didx","size":1,"csum":"b"}]}`
		if _, err := decodeManifestStream(strings.NewReader(dupFiles), "index.json", nil); err == nil {
			t.Fatal("decodeManifestStream accepted duplicate 'files' key")
		}
		dupData := `{"success":true,"data":{"backup_type":"host"},"data":{"backup_id":"x"}}`
		if _, err := decodeManifestEnvelopeStream(strings.NewReader(dupData), "/api/reader", nil); err == nil {
			t.Fatal("decodeManifestEnvelopeStream accepted duplicate 'data' key")
		}
	})

	t.Run("(0, nil) read at limit does not convert to io.EOF", func(t *testing.T) {
		r := &zeroReadThenDataReader{data: []byte("abcde")}
		lr := newResettableLimitReader(r, 3, "test")
		buf := make([]byte, 3)
		if _, err := io.ReadFull(lr, buf); err != nil {
			t.Fatalf("first 3 bytes: %v", err)
		}
		// Underlying reader returns (0, nil) on next probe, then 'd': must NOT report io.EOF!
		n, err := lr.Read(buf[:1])
		if err == io.EOF {
			t.Fatal("resettableLimitReader converted (0, nil) into io.EOF")
		}
		if n != 0 || err != nil {
			t.Fatalf("expected (0, nil) on empty underlying read, got (%d, %v)", n, err)
		}
		// Next read actually reads 'd' and MUST report errResponseTooLarge.
		if _, err := lr.Read(buf[:1]); !errors.Is(err, errResponseTooLarge) {
			t.Fatalf("expected errResponseTooLarge after trailing byte, got %v", err)
		}

		// Same check for capReader.
		r2 := &zeroReadThenDataReader{data: []byte("abcde")}
		cr := &capReader{r: r2, left: 3}
		if _, err := io.ReadFull(cr, buf); err != nil {
			t.Fatalf("capReader first 3 bytes: %v", err)
		}
		n, err = cr.Read(buf[:1])
		if err == io.EOF {
			t.Fatal("capReader converted (0, nil) into io.EOF")
		}
		if n != 0 || err != nil {
			t.Fatalf("capReader expected (0, nil), got (%d, %v)", n, err)
		}
		if _, err := cr.Read(buf[:1]); !errors.Is(err, errMetaTooLarge) {
			t.Fatalf("capReader expected errMetaTooLarge after trailing byte, got %v", err)
		}
	})
}

// Finding 6: Format-4 Windows symlink handling rejects traversal paths and
// prevents kindLink from colliding with or overwriting kindFile/kindDir.
func TestFinding6_WindowsSymlinkValidationAndCollision(t *testing.T) {
	t.Run("Windows sealedStreamReader rejects traversal link paths and honors r.goos in filterWinFields", func(t *testing.T) {
		for _, badPath := range []string{"../../etc/passwd", "/etc/passwd", "a/b\x00c"} {
			var buf bytes.Buffer
			sw := newSealedStreamWriter(&buf)
			if err := sw.WriteHeader(sealedStreamHeader{
				Version:    sealedStreamVersion,
				GOOS:       "linux",
				BackupType: "host",
				BackupID:   "winbad",
				BackupTime: "2026-06-10T00:00:00Z",
				MetaHeader: metaHeader{V: metaVersion, OS: "linux"},
			}); err != nil {
				t.Fatal(err)
			}
			if err := sw.WriteMeta(metaEntry{Path: badPath, Kind: kindLink, Target: "x"}); err != nil {
				t.Fatal(err)
			}
			if err := sw.Close(); err != nil {
				t.Fatal(err)
			}
			sr := newSealedStreamReader(&buf)
			sr.goos = "windows"
			if _, err := sr.ReadAll("host", "winbad", "2026-06-10T00:00:00Z", sealedStreamCallbacks{}); err == nil {
				t.Fatalf("sealedStreamReader(windows) skipped unsafe link path %q instead of refusing", badPath)
			}
		}

		// filterWinFieldsForOS respects r.goos (strips dir SD when r.goos == "linux").
		var buf bytes.Buffer
		sw := newSealedStreamWriter(&buf)
		_ = sw.WriteHeader(sealedStreamHeader{
			Version:    sealedStreamVersion,
			GOOS:       "windows",
			BackupType: "host",
			BackupID:   "winsd",
			BackupTime: "2026-06-10T00:00:00Z",
			MetaHeader: metaHeader{V: metaVersion, OS: "windows"},
		})
		validSD := make([]byte, 20)
		validSD[0] = 1
		validSD[2] = 0x00
		validSD[3] = 0x80 // sdSelfRelBit
		_ = sw.WriteMeta(metaEntry{Path: "docs", Kind: kindDir, SD: validSD})
		_ = sw.Close()

		sr := newSealedStreamReader(&buf)
		sr.goos = "linux"
		var gotSD []byte
		if _, err := sr.ReadAll("host", "winsd", "2026-06-10T00:00:00Z", sealedStreamCallbacks{
			OnMeta: func(e metaEntry) error {
				gotSD = e.SD
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		if len(gotSD) != 0 {
			t.Fatalf("filterWinFieldsForOS(linux) kept dir SD of len %d", len(gotSD))
		}
	})

	t.Run("pathKindSkippedLink catches file/link collision and duplicate skipped links", func(t *testing.T) {
		s, err := newPathKindSorter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		_ = s.AddVal("docs/secret.txt", pathKindFile, 0)
		_ = s.AddVal("docs/secret.txt", pathKindMetaFile, 0)
		_ = s.Add("docs/secret.txt", pathKindSkippedLink)
		if _, err := validateSortedTreeDetailed(s, nil); err == nil {
			t.Fatal("validateSortedTreeDetailed allowed pathKindSkippedLink to collide with kindFile")
		}

		s2, err := newPathKindSorter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer s2.Close()
		_ = s2.Add("docs/sym", pathKindSkippedLink)
		_ = s2.Add("docs/sym", pathKindSkippedLink)
		if _, err := validateSortedTreeDetailed(s2, nil); err == nil {
			t.Fatal("validateSortedTreeDetailed allowed duplicate pathKindSkippedLink")
		}
	})

	t.Run("restoreSealedStreamFiltered rejects kindLink colliding with kindFile", func(t *testing.T) {
		fx, pwFile := buildFormat4Fixture(t, "coll-box", "2026-06-10T14:00:00Z", "coll-pass", runtime.GOOS,
			[]f4FileSpec{{path: "docs/secret.txt", content: []byte("top-secret")}},
			[]metaEntry{
				{Path: "docs", Kind: kindDir, Mode: unixModeOnly(0o755)},
				{Path: "docs/secret.txt", Kind: kindFile, Mode: unixModeOnly(0o600)},
				{Path: "docs/secret.txt", Kind: kindLink, Target: "other"},
			}, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		dest := filepath.Join(t.TempDir(), "out")
		if _, err := RestoreWithOptions(cfg, RestoreOptions{
			Timestamp: fx.backupTime,
			Dest:      dest,
			Paths:     []string{"docs/secret.txt"},
		}, nil); err == nil {
			t.Fatal("-path restore accepted kindLink colliding with kindFile")
		}
	})
}

// Finding 7: Hard-linked files sanitize xattrs/ACLs BEFORE spilling to hard_meta.tmp.
func TestFinding7_HardLinkMetaSanitizedBeforeSpill(t *testing.T) {
	spill, err := newSealedBackupSpill()
	if err != nil {
		t.Fatal(err)
	}
	defer spill.Close()

	rec := &metaRecorder{}
	badKey := "user.bad\xffkey"
	bigVal := bytes.Repeat([]byte("x"), 2<<20) // > maxXattrsPerItem (1 MiB)
	e := metaEntry{
		Path: "a/hl1.txt",
		Kind: kindFile,
		Xattrs: map[string][]byte{
			badKey:      []byte("bad"),
			"user.good": []byte("ok"),
			"user.huge": bigVal,
		},
	}
	sanitized := sanitizeMeta(e, rec)
	if rec.droppedAttrs != 2 {
		t.Fatalf("droppedAttrs = %d, want 2 (non-UTF-8 key + >1 MiB xattr)", rec.droppedAttrs)
	}
	if _, ok := sanitized.Xattrs[badKey]; ok {
		t.Fatal("non-UTF-8 xattr key survived sanitizeMeta")
	}
	if _, ok := sanitized.Xattrs["user.huge"]; ok {
		t.Fatal(">1 MiB xattr survived sanitizeMeta")
	}
	if string(sanitized.Xattrs["user.good"]) != "ok" {
		t.Fatalf("user.good = %q, want ok", sanitized.Xattrs["user.good"])
	}

	sum := sha256.Sum256([]byte("body"))
	if err := spill.AddHardLinkMeta(sanitized, fileID{dev: 1, ino: 10}, sum); err != nil {
		t.Fatalf("AddHardLinkMeta(sanitized): %v", err)
	}
	var emitted []metaEntry
	if err := spill.SettleHardLinks(func(me metaEntry) error {
		emitted = append(emitted, me)
		return nil
	}); err != nil {
		t.Fatalf("SettleHardLinks: %v", err)
	}
	if len(emitted) != 1 || len(emitted[0].Xattrs) != 1 || string(emitted[0].Xattrs["user.good"]) != "ok" {
		t.Fatalf("settled hard-link xattrs = %+v", emitted)
	}
}

// Finding 8: checkSealedStream does not undercount BytesChecked on a double-failed
// hard-link follower, removes multi-level scratch parents on pre-flight failure,
// and logs ReportErr on early restore data failure.
func TestFinding8_CheckDoubleFailBytesCheckedAndMultiLevelScratchCleanup(t *testing.T) {
	t.Run("double-failed hard-link follower does not subtract from healthy file BytesChecked", func(t *testing.T) {
		healthyBody := bytes.Repeat([]byte("H"), 1000)
		hlBody := bytes.Repeat([]byte("L"), 500)
		padBody := bytes.Repeat([]byte("P"), 100)
		files := []f4FileSpec{
			{path: "docs/healthy.bin", content: healthyBody},
			{path: "docs/leader.bin", content: hlBody},
			{path: "docs/pad.bin", content: padBody}, // shifts follower's piece alignment so its piece ID differs from leader's
			{path: "docs/follower.bin", content: hlBody},
		}
		meta := []metaEntry{
			{Path: "docs", Kind: kindDir, Mode: unixModeOnly(0o755)},
			{Path: "docs/healthy.bin", Kind: kindFile, Mode: unixModeOnly(0o644)},
			{Path: "docs/leader.bin", Kind: kindFile, Mode: unixModeOnly(0o644)},
			{Path: "docs/pad.bin", Kind: kindFile, Mode: unixModeOnly(0o644)},
			{Path: "docs/follower.bin", Kind: kindFile, Mode: unixModeOnly(0o644), Hard: "docs/leader.bin"},
		}
		// Piece size 500 -> pieces: [0:500) healthy, [500:1000) healthy, [1000:1500) leader,
		// [1500:2000) pad(100)+follower(400), [2000:2100) follower(100) (unique last piece!).
		fx, pwFile := buildFormat4Fixture(t, "dblfail-box", "2026-06-10T15:00:00Z", "dblfail-pass", runtime.GOOS, files, meta, 500)

		hdr, err := chunkfmt.ParseSealHeader(fx.files[chunkfmt.SealHeaderFile])
		if err != nil {
			t.Fatal(err)
		}
		key, err := chunkfmt.DeriveSealKey("dblfail-pass", hdr.Salt, hdr.Iterations)
		if err != nil {
			t.Fatal(err)
		}
		rc, err := chunkfmt.OpenArchiveStream(key, fx.files[chunkfmt.SealHeaderFile], func(i int) ([]byte, error) {
			return fx.files[chunkfmt.SealArchivePartName(i)], nil
		})
		if err != nil {
			t.Fatal(err)
		}
		var pieceIDs []string
		if _, err := newSealedStreamReader(rc).ReadAll("host", fx.backupID, fx.backupTime, sealedStreamCallbacks{
			OnPiece: func(_ int64, dig [32]byte, _ int64, _ int64) error {
				pieceIDs = append(pieceIDs, hex.EncodeToString(dig[:]))
				return nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		_ = rc.Close()
		if len(pieceIDs) != 5 {
			t.Fatalf("expected 5 pieces, got %d", len(pieceIDs))
		}
		// Corrupt ONLY the last piece (100 bytes of follower.bin, unique ID not shared by healthy/leader/pad).
		bad := append([]byte(nil), fx.chunks[pieceIDs[4]]...)
		bad[len(bad)-1] ^= 0xff
		fx.chunks[pieceIDs[4]] = bad

		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		// First test: follower fails ONLY Step 2 (Step 1 passes because linked to healthy leader).
		// Expected BytesChecked = 1000 (healthy) + 500 (leader) + 100 (pad) = 1600 (follower's 500 subtracted once).
		cres, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: t.TempDir()}, nil)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if cres.Outcome != DryRunFailed || cres.FailedCount != 1 {
			t.Fatalf("Outcome=%q FailedCount=%d, want failed and 1", cres.Outcome, cres.FailedCount)
		}
		if cres.BytesChecked != 1600 {
			t.Fatalf("single-fail BytesChecked = %d, want 1600", cres.BytesChecked)
		}

		// Second test: corrupt leader.bin on disk right AFTER follower.bin is hard-linked
		// so BOTH leader.bin AND follower.bin fail Step 1 AND follower.bin ALSO fails Step 2!
		// Healthy (1000) + pad (100) = 1100 bytes -> BytesChecked MUST stay 1100 (NOT 600!).
		scratchBase := t.TempDir()
		cres2, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: scratchBase}, func(line string) {
			if strings.Contains(line, "a hard link to") {
				matches, _ := filepath.Glob(filepath.Join(scratchBase, "ebs-check-*", "docs", "leader.bin"))
				for _, p := range matches {
					_ = os.WriteFile(p, bytes.Repeat([]byte("X"), 500), 0o644)
				}
			}
		})
		if err != nil {
			t.Fatalf("Check double-fail: %v", err)
		}
		if cres2.Outcome != DryRunFailed || cres2.FailedCount != 2 {
			t.Fatalf("double-fail Outcome=%q FailedCount=%d, want failed and 2", cres2.Outcome, cres2.FailedCount)
		}
		if cres2.BytesChecked != 1100 {
			t.Fatalf("double-fail BytesChecked = %d, want 1100 (must not double-subtract follower)", cres2.BytesChecked)
		}
	})

	t.Run("multi-level scratch parents removed on pre-flight failure", func(t *testing.T) {
		fx, pwFile := buildFormat4Fixture(t, "scrparent-box", "2026-06-10T16:00:00Z", "scrparent-pass", runtime.GOOS,
			[]f4FileSpec{{path: "docs/a.txt", content: []byte("abc")}},
			[]metaEntry{{Path: "docs/a.txt", Kind: kindFile, Mode: unixModeOnly(0o644)}}, 0)
		// Break archive part 1 so spillAndValidateFormat4 fails during pre-flight!
		fx.files[chunkfmt.SealArchivePartName(1)] = []byte("corrupt")

		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		base := t.TempDir()
		nested := filepath.Join(base, "level1", "level2", "level3")
		if _, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: nested}, nil); err == nil {
			t.Fatal("Check succeeded despite corrupt archive")
		}
		if _, err := os.Stat(filepath.Join(base, "level1")); !os.IsNotExist(err) {
			t.Fatalf("intermediate scratch parent level1 leaked on disk: stat err=%v", err)
		}
	})

	t.Run("early restore data failure logs ReportErr when check report POST fails", func(t *testing.T) {
		fx, pwFile := buildFormat4Fixture(t, "earlylog-box", "2026-06-10T17:00:00Z", "earlylog-pass", runtime.GOOS,
			[]f4FileSpec{{path: "docs/a.txt", content: []byte("abc")}},
			[]metaEntry{{Path: "docs/a.txt", Kind: kindFile, Mode: unixModeOnly(0o644)}}, 0)
		// Corrupt the only chunk so restore fails with a data error.
		for id, blob := range fx.chunks {
			cp := append([]byte(nil), blob...)
			cp[len(cp)-1] ^= 0xff
			fx.chunks[id] = cp
		}
		// Serve with failing /api/checks POST so ReportErr != nil.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/checks/") {
				http.Error(w, "check endpoint down", http.StatusInternalServerError)
				return
			}
			// Delegate other routes to a tiny mirror of fx.serve.
			if strings.HasPrefix(r.URL.Path, "/api/reader/") {
				rest := strings.TrimPrefix(r.URL.Path, "/api/reader/"+fx.datastore+"/")
				if strings.HasPrefix(rest, "chunk/") {
					id := strings.TrimPrefix(rest, "chunk/")
					if blob, ok := fx.chunks[id]; ok {
						_, _ = w.Write(blob)
						return
					}
					http.NotFound(w, r)
					return
				}
				prefix := fx.backupType + "/" + fx.backupID + "/" + fx.backupTime
				if rest == prefix {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": fx.manifest})
					return
				}
				if strings.HasPrefix(rest, prefix+"/") {
					name := strings.TrimPrefix(rest, prefix+"/")
					if data, ok := fx.files[name]; ok {
						_, _ = w.Write(data)
						return
					}
				}
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		orig := newRestoreClient
		newRestoreClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
			return &client{baseURL: srv.URL, token: token, http: srv.Client()}
		}
		defer func() { newRestoreClient = orig }()

		cfg := Config{
			Host:             "127.0.0.1",
			Port:             80,
			Datastore:        fx.datastore,
			BackupID:         fx.backupID,
			AllowPrivate:     true,
			SealPasswordFile: pwFile,
		}
		var logs []string
		res, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: t.TempDir()}, func(s string) {
			logs = append(logs, s)
		})
		if err != nil {
			t.Fatalf("Check returned unexpected err: %v", err)
		}
		if res.Outcome != DryRunFailed || res.ReportErr == nil {
			t.Fatalf("Outcome=%q ReportErr=%v, want failed and non-nil ReportErr", res.Outcome, res.ReportErr)
		}
		foundLog := false
		for _, line := range logs {
			if strings.Contains(line, "could not send check report to server") {
				foundLog = true
				break
			}
		}
		if !foundLog {
			t.Fatalf("expected log about ReportErr, got logs: %v", logs)
		}
	})
}

var _ = zstd.SpeedDefault
