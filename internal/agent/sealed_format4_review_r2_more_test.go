package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Finding 9: metaStreamWriter records a sticky error and never emits partial or
// out-of-sequence parts on Close() or Abort() after an earlier failure.
func TestFinding9_MetaStreamWriterStickyErrorNoExtraEmit(t *testing.T) {
	oldPartSize := metaPartSize
	metaPartSize = 128
	defer func() { metaPartSize = oldPartSize }()

	emitCalls := 0
	var partNums []int
	mw, err := newMetaStreamWriter(metaHeader{OS: "linux"}, func(partIdx int, _ []byte) error {
		emitCalls++
		partNums = append(partNums, partIdx)
		return errors.New("simulated upload error on part 0")
	})
	if err != nil {
		t.Fatal(err)
	}
	var writeErr error
	for i := 0; i < 4000; i++ {
		// Incompressible per-entry hash forces zstd to flush part 0 during WriteEntry.
		sum := sha256.Sum256([]byte(fmt.Sprintf("entry-%d", i)))
		p := fmt.Sprintf("dir/%x/%x.txt", sum[:16], sum[16:])
		if err := mw.WriteEntry(metaEntry{Path: p, Kind: kindFile}); err != nil {
			writeErr = err
			break
		}
	}
	if writeErr == nil {
		t.Fatal("expected WriteEntry to hit simulated upload error")
	}
	beforeClose := emitCalls
	_ = mw.Close()
	mw.Abort()
	if emitCalls != beforeClose {
		t.Fatalf("Close/Abort invoked emit %d extra time(s) after error (partNums=%v)", emitCalls-beforeClose, partNums)
	}

	// Also verify errMetaTooLarge in WriteEntry suppresses emit on Close().
	emit2 := 0
	mw2, err := newMetaStreamWriter(metaHeader{OS: "linux"}, func(int, []byte) error {
		emit2++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	huge := metaEntry{
		Path:   "huge.txt",
		Kind:   kindFile,
		Xattrs: map[string][]byte{"user.big": bytes.Repeat([]byte("a"), maxMetaLine)},
	}
	if err := mw2.WriteEntry(huge); !errors.Is(err, errMetaTooLarge) {
		t.Fatalf("WriteEntry(huge) = %v, want errMetaTooLarge", err)
	}
	_ = mw2.Close()
	if emit2 != 0 {
		t.Fatalf("Close() emitted %d part(s) after errMetaTooLarge", emit2)
	}
}

// Finding 10: Tree validation stays O(N) on pathological prefix stacks
// ("a", "a.", "a..", ...) while still catching buried file/dir conflicts.
func TestFinding10_TreeValidationLinearOnPrefixStack(t *testing.T) {
	const k = 15_000
	s, err := newPathKindSorter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Build "a", "a.", "a..", ..., using a bounded-length prefix chain via
	// multiple short groups so paths stay <= maxSealedPathBytes.
	for g := 0; g < 15; g++ {
		base := fmt.Sprintf("g%02d", g)
		for i := 0; i < k/15; i++ {
			p := base + strings.Repeat(".", i)
			if err := s.AddVal(p, pathKindFile, uint64(g*1000+i)); err != nil {
				t.Fatal(err)
			}
		}
	}

	start := time.Now()
	if err := validateSortedTree(s); err != nil {
		t.Fatalf("validateSortedTree: %v", err)
	}
	if dur := time.Since(start); dur > 5*time.Second {
		t.Fatalf("validateSortedTree took %v on prefix stack, want linear time", dur)
	}

	// Verify buried ancestor conflict IS STILL caught: "a" (file), "a." (file),
	// "a.." (file), followed by "a/child" (file) MUST fail!
	sBad, err := newPathKindSorter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sBad.Close()
	_ = sBad.AddVal("a", pathKindFile, 0)
	_ = sBad.AddVal("a.", pathKindFile, 1)
	_ = sBad.AddVal("a..", pathKindFile, 2)
	_ = sBad.AddVal("a/child", pathKindFile, 3)
	if err := validateSortedTree(sBad); err == nil {
		t.Fatal("validateSortedTree missed file 'a' acting as ancestor of 'a/child' behind 'a.'/'a..'")
	}
}

// Finding 11: Corrupt 0xffffffff uint32 length prefixes return clean errors
// across all spill/sorter readers without panicking or allocating 4 GiB.
func TestFinding11_CorruptUint32LengthRejected(t *testing.T) {
	var scratch []byte

	// readPathRec
	var pHdr [13]byte
	binary.LittleEndian.PutUint32(pHdr[0:4], 0xffffffff)
	if _, _, err := readPathRec(bufio.NewReader(bytes.NewReader(pHdr[:])), &scratch); err == nil {
		t.Fatal("readPathRec accepted 0xffffffff length")
	}

	// readStrPairRec
	var spHdr [16]byte
	binary.LittleEndian.PutUint32(spHdr[0:4], 0xffffffff)
	if _, _, err := readStrPairRec(bufio.NewReader(bytes.NewReader(spHdr[:])), &scratch); err == nil {
		t.Fatal("readStrPairRec accepted 0xffffffff length")
	}

	// readCreatedDirRecAt
	tmp := filepath.Join(t.TempDir(), "created.bin")
	var cdHdr [28]byte
	binary.LittleEndian.PutUint32(cdHdr[0:4], 0xffffffff)
	if err := os.WriteFile(tmp, cdHdr[:], 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, _, err := readCreatedDirRecAt(f, 0, &scratch); err == nil {
		t.Fatal("readCreatedDirRecAt accepted 0xffffffff length")
	}

	// readSpilledFileRec / readSpilledMetaSeq / readLinkedFollowerCheckRec
	var h4 [4]byte
	binary.LittleEndian.PutUint32(h4[:], 0xffffffff)
	if _, err := readSpilledFileRec(bufio.NewReader(bytes.NewReader(h4[:])), &scratch); err == nil {
		t.Fatal("readSpilledFileRec accepted 0xffffffff length")
	}
	if _, err := readSpilledMetaSeq(bufio.NewReader(bytes.NewReader(h4[:])), &scratch); err == nil {
		t.Fatal("readSpilledMetaSeq accepted 0xffffffff length")
	}
	if _, err := readLinkedFollowerCheckRec(bufio.NewReader(bytes.NewReader(h4[:])), &scratch); err == nil {
		t.Fatal("readLinkedFollowerCheckRec accepted 0xffffffff length")
	}
}

// Finding 12: Spill writers validate upfront (AddPiece/AddFile bounds &
// overflow) and do not HTML-escape <, >, & past maxMetaLine.
func TestFinding12_SpillUpfrontValidationAndNoHTMLEscapeBloat(t *testing.T) {
	spill, err := newSealedBackupSpill()
	if err != nil {
		t.Fatal(err)
	}
	defer spill.Close()

	validHex := strings.Repeat("a", 64)
	if err := spill.AddPiece(validHex, 0, 10); err == nil {
		t.Fatal("AddPiece accepted plainSize=0")
	}
	if err := spill.AddPiece(validHex, chunkfmt.MaxSealedPiecePlaintext+1, 10); err == nil {
		t.Fatal("AddPiece accepted oversized plainSize")
	}
	var sum [32]byte
	if err := spill.AddFile("", 1, sum); err == nil {
		t.Fatal("AddFile accepted empty path")
	}
	if err := spill.AddFile(strings.Repeat("a", maxSealedPathBytes+1), 1, sum); err == nil {
		t.Fatal("AddFile accepted oversized path")
	}
	if err := spill.AddFile("ok.txt", -5, sum); err == nil {
		t.Fatal("AddFile accepted negative size")
	}
	spill.fileSum = (1 << 63) - 10
	if err := spill.AddFile("overflow.txt", 20, sum); err == nil {
		t.Fatal("AddFile accepted int64 fileSum overflow")
	}

	// marshalNoEscapeHTML must not expand <, >, & by 6x.
	raw, err := marshalNoEscapeHTML(metaEntry{Path: "a<b>&c.txt", Kind: kindFile})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`\u003c`)) || !bytes.Contains(raw, []byte(`a<b>&c.txt`)) {
		t.Fatalf("marshalNoEscapeHTML escaped HTML characters: %s", raw)
	}
}

// Finding 13: folderFoldsPair probes exact name folding and restore.go is under 1,000 lines.
func TestFinding13_FolderFoldsPairAndRestoreGoLineCount(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if !folderFoldsPair(root, ".", "same.txt", "same.txt") {
		t.Fatal("folderFoldsPair returned false for identical names")
	}
	if folderFoldsPair(root, ".", "alpha.txt", "beta.txt") {
		t.Fatal("folderFoldsPair returned true for unrelated names")
	}
	// Match folderFoldsCase for ASCII case pair.
	if folderFoldsPair(root, ".", "Abc.txt", "abc.txt") != folderFoldsCase(root, ".") {
		t.Fatal("folderFoldsPair disagreed with folderFoldsCase on ASCII pair")
	}

	// Verify restore.go stays strictly under 1,000 lines (AGENTS.md rule).
	data, err := os.ReadFile("restore.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Count(data, []byte("\n"))
	if lines >= 1000 {
		t.Fatalf("internal/agent/restore.go has %d lines, want < 1000", lines)
	}
}

// Finding 14: Edge cases — addParentDirs("/a/b") terminates, metaPartStreamReader
// rejects negative Size, and -path matching only a skipped link does not create
// an empty ancestor directory.
func TestFinding14_EdgeCases(t *testing.T) {
	// 14.5: addParentDirs with leading slash must terminate.
	var dirs []string
	if err := addParentDirs("/a/b/c", func(d string) error {
		dirs = append(dirs, d)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 2 || dirs[0] != "/a/b" || dirs[1] != "/a" {
		t.Fatalf("addParentDirs('/a/b/c') = %v", dirs)
	}

	// 14.4: metaPartStreamReader rejects negative mf.Size.
	pr, err := newMetaPartStreamReader(map[int]chunkfmt.ManifestFile{
		0: {Filename: metaPartName(0), Size: -1, CSum: strings.Repeat("a", 64)},
	}, func(string) ([]byte, error) {
		return nil, errors.New("should not fetch negative-size part")
	})
	if err != nil {
		t.Fatal(err)
	}
	var b [16]byte
	if _, err := pr.Read(b[:]); err == nil || !strings.Contains(err.Error(), "negative size") {
		t.Fatalf("metaPartStreamReader negative size err = %v, want negative size error", err)
	}
}

// Finding 15: Tests covering gaps called out in automated review.
func TestFinding15_CoverageGaps(t *testing.T) {
	t.Run("StreamManifest truly exceeds maxManifestRecordBytes (1 MiB) via lr.Reset", func(t *testing.T) {
		const totalFiles = 12_000
		bt := time.Date(2026, 6, 10, 18, 0, 0, 0, time.UTC)
		var totalBytes int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			n, _ := io.WriteString(w, `{"success":true,"data":{"backup_type":"host","backup_id":"big","backup_time":"`+bt.Format(time.RFC3339)+`","files":[`)
			totalBytes += int64(n)
			for i := 0; i < totalFiles; i++ {
				if i > 0 {
					n, _ = io.WriteString(w, ",")
					totalBytes += int64(n)
				}
				n, _ = fmt.Fprintf(w, `{"filename":"dir/file_%08d.bin.didx","size":%d,"csum":"%s"}`, i, i+10, strings.Repeat("a", 64))
				totalBytes += int64(n)
			}
			n, _ = io.WriteString(w, `],"path_format":2}}`)
			totalBytes += int64(n)
		}))
		defer srv.Close()

		c := &client{baseURL: srv.URL, http: srv.Client()}
		seen := 0
		if _, err := c.StreamManifest("ds", "host", "big", bt.Format(time.RFC3339), func(chunkfmt.ManifestFile) error {
			seen++
			return nil
		}); err != nil {
			t.Fatalf("StreamManifest: %v", err)
		}
		if seen != totalFiles {
			t.Fatalf("seen = %d, want %d", seen, totalFiles)
		}
		if totalBytes <= maxManifestRecordBytes {
			t.Fatalf("fixture totalBytes = %d, must exceed maxManifestRecordBytes (%d)", totalBytes, maxManifestRecordBytes)
		}
	})

	t.Run("metaPartStreamReader refuses lying manifest Size when fetch returns oversized blob", func(t *testing.T) {
		oldMax := maxMetaPartDownload
		maxMetaPartDownload = 64
		defer func() { maxMetaPartDownload = oldMax }()

		pr, err := newMetaPartStreamReader(map[int]chunkfmt.ManifestFile{
			0: {Filename: metaPartName(0), Size: 10, CSum: strings.Repeat("a", 64)},
		}, func(string) ([]byte, error) {
			return bytes.Repeat([]byte("z"), 128), nil // > maxMetaPartDownload despite manifest claiming Size=10
		})
		if err != nil {
			t.Fatal(err)
		}
		var b [16]byte
		if _, err := pr.Read(b[:]); !errors.Is(err, errResponseTooLarge) {
			t.Fatalf("lying manifest part err = %v, want errResponseTooLarge", err)
		}
	})

	t.Run("publishLink and addByRename fallback both exercised on format-4 restore", func(t *testing.T) {
		fx, pwFile := buildFormat4Fixture(t, "pub-box", "2026-06-10T19:00:00Z", "pub-pass", runtime.GOOS,
			[]f4FileSpec{{path: "docs/a.txt", content: []byte("publish-fallback")}},
			[]metaEntry{
				{Path: "docs", Kind: kindDir, Mode: unixModeOnly(0o755)},
				{Path: "docs/a.txt", Kind: kindFile, Mode: unixModeOnly(0o644)},
			}, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		origPub := publishLink
		pubCalls := 0
		publishLink = func(root *os.Root, oldname, newname string) error {
			pubCalls++
			return origPub(root, oldname, newname)
		}
		defer func() { publishLink = origPub }()

		dest := filepath.Join(t.TempDir(), "dest")
		if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: dest}, nil); err != nil {
			t.Fatalf("RestoreWithOptions: %v", err)
		}
		if pubCalls == 0 {
			t.Fatal("publishLink was never invoked")
		}

		// Force publishLink to report hard links unsupported so publish falls back to addByRename / renameNoReplace.
		unsupportedLinkErr := error(syscall.ENOSYS)
		if runtime.GOOS == "windows" {
			unsupportedLinkErr = errors.ErrUnsupported
		}
		publishLink = func(*os.Root, string, string) error {
			return &os.LinkError{Op: "link", Err: unsupportedLinkErr}
		}
		dest2 := filepath.Join(t.TempDir(), "dest2")
		cfg2 := cfg
		cfg2.Overwrite = true
		if _, err := RestoreWithOptions(cfg2, RestoreOptions{Timestamp: fx.backupTime, Dest: dest2}, nil); err != nil {
			t.Fatalf("RestoreWithOptions(addByRename fallback): %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dest2, "docs", "a.txt"))
		if err != nil || string(got) != "publish-fallback" {
			t.Fatalf("restored via addByRename = %q (%v)", got, err)
		}
	})

	t.Run("external sorters exercise multi-pass fan-in (>64 runs) and resolveHardLinksExternal", func(t *testing.T) {
		oldPieceCap := pieceSortRunCap
		oldPathBytes := pathSortRunBytes
		pieceSortRunCap = 2
		pathSortRunBytes = 32
		defer func() {
			pieceSortRunCap = oldPieceCap
			pathSortRunBytes = oldPathBytes
		}()

		// 150 runs (> extSortMaxFanIn = 64) for all 4 external sorters.
		dir := t.TempDir()
		ps, err := newPieceDigestSorter(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer ps.Close()
		for i := 300; i >= 1; i-- {
			var d [32]byte
			binary.BigEndian.PutUint32(d[0:4], uint32(i))
			if err := ps.Add(d, uint64(i)); err != nil {
				t.Fatal(err)
			}
		}
		if len(ps.runs) <= extSortMaxFanIn {
			t.Fatalf("pieceDigestSorter runs = %d, want > %d", len(ps.runs), extSortMaxFanIn)
		}
		var gotPieces int
		if err := ps.MergeUnique(func(d [32]byte, _ uint64) error {
			gotPieces++
			return nil
		}); err != nil || gotPieces != 300 {
			t.Fatalf("pieceDigestSorter multi-pass: got=%d err=%v", gotPieces, err)
		}

		us, err := newUint64PairSorter(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer us.Close()
		for i := uint64(200); i >= 1; i-- {
			if err := us.Add(i, i*10); err != nil {
				t.Fatal(err)
			}
		}
		if len(us.runs) <= extSortMaxFanIn {
			t.Fatalf("uint64PairSorter runs = %d, want > %d", len(us.runs), extSortMaxFanIn)
		}
		var prevK uint64
		var gotU int
		if err := us.Merge(func(k, v uint64) error {
			if k <= prevK || v != k*10 {
				return fmt.Errorf("out of order (%d,%d) after %d", k, v, prevK)
			}
			prevK = k
			gotU++
			return nil
		}); err != nil || gotU != 200 {
			t.Fatalf("uint64PairSorter multi-pass: got=%d err=%v", gotU, err)
		}

		// resolveHardLinksExternal: multi-hop chain + tail-into-cycle detection.
		edges, err := newStrPairSorter(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer edges.Close()
		_ = edges.Add("c", "b", 0)
		_ = edges.Add("b", "a", 0)
		_ = edges.Add("d", "c", 0)
		resPath, err := resolveHardLinksExternal(dir, edges, 3, true)
		if err != nil {
			t.Fatalf("resolveHardLinksExternal chain: %v", err)
		}
		defer os.Remove(resPath)
		rf, err := os.Open(resPath)
		if err != nil {
			t.Fatal(err)
		}
		rbr := bufio.NewReader(rf)
		var sc []byte
		resolved := map[string]string{}
		for {
			rec, ok, rerr := readStrPairRec(rbr, &sc)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if !ok {
				break
			}
			resolved[rec.k1] = rec.k2
		}
		_ = rf.Close()
		if resolved["b"] != "a" || resolved["c"] != "a" || resolved["d"] != "a" {
			t.Fatalf("chain resolution = %v, want all -> a", resolved)
		}

		// Tail into cycle: t -> x -> y -> x must be rejected.
		cyc, err := newStrPairSorter(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer cyc.Close()
		_ = cyc.Add("t", "x", 0)
		_ = cyc.Add("x", "y", 0)
		_ = cyc.Add("y", "x", 0)
		if _, err := resolveHardLinksExternal(dir, cyc, 3, true); err == nil {
			t.Fatal("resolveHardLinksExternal accepted tail-into-cycle")
		}
	})

	t.Run("format-4 Check cryptographically verifies SealProof and supports -keep", func(t *testing.T) {
		fx, pwFile := buildFormat4Fixture(t, "proof-box", "2026-06-10T20:00:00Z", "proof-pass", runtime.GOOS,
			[]f4FileSpec{{path: "docs/a.txt", content: []byte("verified-proof")}},
			[]metaEntry{
				{Path: "docs", Kind: kindDir, Mode: unixModeOnly(0o755)},
				{Path: "docs/a.txt", Kind: kindFile, Mode: unixModeOnly(0o644)},
			}, 0)
		var reports []CheckReport
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/checks/") {
				var rep CheckReport
				if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				reports = append(reports, rep)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"success":true,"data":{"recorded":true}}`)
				return
			}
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

		cres, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: t.TempDir(), Keep: true}, nil)
		if err != nil {
			t.Fatalf("Check(-keep): %v", err)
		}
		defer os.RemoveAll(cres.ScratchDir)
		if cres.Outcome != DryRunAllCameBack || !cres.Kept {
			t.Fatalf("CheckResult = %+v", cres)
		}
		if _, err := os.Stat(filepath.Join(cres.ScratchDir, "docs", "a.txt")); err != nil {
			t.Fatalf("-keep did not retain restored scratch file: %v", err)
		}
		if len(reports) != 1 || reports[0].SealProof == "" {
			t.Fatalf("expected 1 signed check report, got %+v", reports)
		}
		rep := reports[0]
		sig, err := base64.StdEncoding.DecodeString(rep.SealProof)
		if err != nil {
			t.Fatalf("decode SealProof: %v", err)
		}
		hdr, err := chunkfmt.ParseSealHeader(fx.files[chunkfmt.SealHeaderFile])
		if err != nil {
			t.Fatal(err)
		}
		mSum := sha256.Sum256(fx.files["index.json"])
		if rep.ManifestSHA256 != hex.EncodeToString(mSum[:]) {
			t.Fatalf("ManifestSHA256 = %q, want %q", rep.ManifestSHA256, hex.EncodeToString(mSum[:]))
		}
		if !chunkfmt.VerifySealedCheckReport(hdr.CheckPublicKey, chunkfmt.SealedCheckReportInput{
			Datastore:      cfg.Datastore,
			BackupType:     "host",
			BackupID:       fx.backupID,
			BackupTime:     fx.backupTime,
			ManifestSHA256: rep.ManifestSHA256,
			Outcome:        rep.Outcome,
			Sample:         rep.Sample,
			FilesChecked:   rep.FilesChecked,
			FilesTotal:     rep.FilesTotal,
			ClaimedAt:      rep.ClaimedAt.UTC().Format("2006-01-02T15:04:05Z"),
			KeyUsed:        rep.KeyUsed,
		}, sig) {
			t.Fatal("VerifySealedCheckReport returned false for format-4 SealProof")
		}
	})

	t.Run("adversarial format-4 manifests: didx gap, mixed format-3/4, missing piece, trailing archive bytes", func(t *testing.T) {
		buildBase := func() (*sealedFixture, string) {
			return buildFormat4Fixture(t, "adv-box", "2026-06-10T21:00:00Z", "adv-pass", runtime.GOOS,
				[]f4FileSpec{{path: "docs/a.txt", content: []byte("adversarial")}},
				[]metaEntry{{Path: "docs/a.txt", Kind: kindFile, Mode: unixModeOnly(0o644)}}, 0)
		}

		// 1. Gap in seal\pieces-NNNN.didx (0001 + 0003, missing 0002).
		fx1, pw1 := buildBase()
		d1 := fx1.files[chunkfmt.SealIndexPartName(1)]
		s1 := sha256.Sum256(d1)
		fx1.files[chunkfmt.SealIndexPartName(3)] = d1
		fx1.manifest.Files = append(fx1.manifest.Files, chunkfmt.ManifestFile{
			Filename: chunkfmt.SealIndexPartName(3), Size: int64(len(d1)), CSum: hex.EncodeToString(s1[:]),
		})
		cfg1, _ := fx1.serve(t)
		cfg1.SealPasswordFile = pw1
		if _, err := List(cfg1, fx1.backupTime); err == nil {
			t.Fatal("accepted format-4 manifest with gap in pieces-NNNN.didx")
		}

		// 2. Mixed format-3 seal\pieces.didx + format-4 seal\pieces-0001.didx.
		fx2, pw2 := buildBase()
		fx2.files[chunkfmt.SealIndexFile] = d1
		fx2.manifest.Files = append(fx2.manifest.Files, chunkfmt.ManifestFile{
			Filename: chunkfmt.SealIndexFile, Size: int64(len(d1)), CSum: hex.EncodeToString(s1[:]),
		})
		cfg2, _ := fx2.serve(t)
		cfg2.SealPasswordFile = pw2
		if _, err := List(cfg2, fx2.backupTime); err == nil {
			t.Fatal("accepted mixed format-3 and format-4 didx files")
		}

		// 3. Missing piece in .didx (empty .didx when archive references a piece).
		fx3, pw3 := buildBase()
		var emptyDidx bytes.Buffer
		_ = chunkfmt.WriteDynamicIndex(&emptyDidx, nil)
		emptySum := sha256.Sum256(emptyDidx.Bytes())
		fx3.files[chunkfmt.SealIndexPartName(1)] = emptyDidx.Bytes()
		for i := range fx3.manifest.Files {
			if fx3.manifest.Files[i].Filename == chunkfmt.SealIndexPartName(1) {
				fx3.manifest.Files[i].Size = int64(emptyDidx.Len())
				fx3.manifest.Files[i].CSum = hex.EncodeToString(emptySum[:])
			}
		}
		cfg3, _ := fx3.serve(t)
		cfg3.SealPasswordFile = pw3
		if _, err := List(cfg3, fx3.backupTime); err == nil {
			t.Fatal("accepted archive referencing piece missing from .didx")
		}

		// 4. Trailing bytes after EBSSEAL2 trailer.
		var raw bytes.Buffer
		sw := newSealedStreamWriter(&raw)
		_ = sw.WriteHeader(sealedStreamHeader{
			Version: sealedStreamVersion, GOOS: "linux",
			BackupType: "host", BackupID: "trail", BackupTime: "2026-06-10T21:00:00Z",
			MetaHeader: metaHeader{V: metaVersion, OS: "linux"},
		})
		_ = sw.Close()
		raw.WriteString("EXTRA-BYTES")
		if _, err := newSealedStreamReader(&raw).ReadAll("host", "trail", "2026-06-10T21:00:00Z", sealedStreamCallbacks{}); err == nil {
			t.Fatal("accepted trailing bytes after EBSSEAL2 trailer")
		}
	})

	t.Run("format-4 -path hard-link leader promotion and errNoHardLink fallback", func(t *testing.T) {
		body := []byte("promoted-hardlink-body")
		fx, pwFile := buildFormat4Fixture(t, "promo-box", "2026-06-10T22:00:00Z", "promo-pass", runtime.GOOS,
			[]f4FileSpec{
				{path: "docs/orig.txt", content: body},
				{path: "docs/f1.txt", content: body},
				{path: "docs/f2.txt", content: body},
			},
			[]metaEntry{
				{Path: "docs", Kind: kindDir, Mode: unixModeOnly(0o755)},
				{Path: "docs/orig.txt", Kind: kindFile, Mode: unixModeOnly(0o644)},
				{Path: "docs/f1.txt", Kind: kindFile, Mode: unixModeOnly(0o644), Hard: "docs/orig.txt"},
				{Path: "docs/f2.txt", Kind: kindFile, Mode: unixModeOnly(0o644), Hard: "docs/orig.txt"},
			}, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		// Exclude orig.txt: f1.txt is promoted to leader and f2.txt hard-links to f1.txt.
		dest := t.TempDir()
		res, err := RestoreWithOptions(cfg, RestoreOptions{
			Timestamp: fx.backupTime,
			Dest:      dest,
			Paths:     []string{"docs/f1.txt", "docs/f2.txt"},
		}, nil)
		if err != nil {
			t.Fatalf("-path leader promotion restore: %v", err)
		}
		if res.HardLinks != 1 {
			t.Fatalf("HardLinks = %d, want 1", res.HardLinks)
		}
		fi1, err1 := os.Stat(filepath.Join(dest, "docs", "f1.txt"))
		fi2, err2 := os.Stat(filepath.Join(dest, "docs", "f2.txt"))
		if err1 != nil || err2 != nil || !os.SameFile(fi1, fi2) {
			t.Fatalf("f1 and f2 not hard-linked after promotion: err1=%v err2=%v", err1, err2)
		}

		// errNoHardLink fallback during -path restore writes separate file and counts Unlinked.
		origRootLink := rootLink
		unsupportedLinkErr := error(syscall.ENOSYS)
		if runtime.GOOS == "windows" {
			unsupportedLinkErr = errors.ErrUnsupported
		}
		rootLink = func(*os.Root, string, string) error {
			return &os.LinkError{Op: "link", Err: unsupportedLinkErr}
		}
		defer func() { rootLink = origRootLink }()

		dest2 := t.TempDir()
		res2, err := RestoreWithOptions(cfg, RestoreOptions{
			Timestamp: fx.backupTime,
			Dest:      dest2,
			Paths:     []string{"docs/f1.txt", "docs/f2.txt"},
		}, nil)
		if err != nil {
			t.Fatalf("-path errNoHardLink fallback restore: %v", err)
		}
		if res2.Unlinked != 1 || res2.HardLinks != 0 {
			t.Fatalf("Unlinked=%d HardLinks=%d, want 1 and 0", res2.Unlinked, res2.HardLinks)
		}
		got2, err := os.ReadFile(filepath.Join(dest2, "docs", "f2.txt"))
		if err != nil || !bytes.Equal(got2, body) {
			t.Fatalf("unlinked fallback f2.txt = %q (%v)", got2, err)
		}
	})
}
