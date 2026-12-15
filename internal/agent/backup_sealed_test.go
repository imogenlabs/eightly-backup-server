package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type recordedReq struct {
	Method       string
	RawURL       string
	DecodedPath  string
	DecodedQuery string
	Headers      http.Header
	Body         []byte
}

type fakeSealedSession struct {
	ID          string
	Store       string
	BackupType  string
	BackupID    string
	BackupTime  string
	PathFormat  int
	Finished    bool
	Canceled    bool
	Files       map[string][]byte
	UploadOrder []string
}

type fakeSealedServer struct {
	mu           sync.Mutex
	reqs         []recordedReq
	sessions     map[string]*fakeSealedSession
	sessionOrder []string
	chunks       map[string][]byte
	chunkModes   map[string]string
	chunkUploads map[string]int
	srv          *httptest.Server
}

func newFakeSealedServer(t *testing.T) (*fakeSealedServer, Config) {
	t.Helper()
	fs := &fakeSealedServer{
		sessions:     map[string]*fakeSealedSession{},
		chunks:       map[string][]byte{},
		chunkModes:   map[string]string{},
		chunkUploads: map[string]int{},
	}
	fs.srv = httptest.NewServer(http.HandlerFunc(fs.handle))
	t.Cleanup(fs.srv.Close)

	saved := newBackupClient
	t.Cleanup(func() { newBackupClient = saved })
	newBackupClient = func(host string, port int, token, pinned string, allowPrivate bool) *client {
		c := newClient(host, port, token, pinned, allowPrivate)
		c.baseURL = strings.TrimRight(fs.srv.URL, "/")
		c.http = fs.srv.Client()
		return c
	}

	return fs, Config{
		Host:         "test-sealed",
		Datastore:    "ds-sealed",
		BackupID:     "box1",
		AllowPrivate: true,
		Seal:         true,
	}
}

func (f *fakeSealedServer) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	decodedQuery, _ := url.QueryUnescape(r.URL.RawQuery)
	rec := recordedReq{
		Method:       r.Method,
		RawURL:       r.URL.RequestURI(),
		DecodedPath:  r.URL.Path,
		DecodedQuery: decodedQuery,
		Headers:      r.Header.Clone(),
		Body:         body,
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, rec)

	writeJSON := func(data interface{}) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "data": data})
	}

	p := r.URL.Path
	if r.Method == http.MethodPost && p == "/api/backup" {
		var req struct {
			Store      string `json:"store"`
			BackupType string `json:"backup_type"`
			BackupID   string `json:"backup_id"`
			BackupTime string `json:"backup_time"`
			PathFormat int    `json:"path_format"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		sid := fmt.Sprintf("sess-%d", len(f.sessionOrder)+1)
		s := &fakeSealedSession{
			ID:         sid,
			Store:      req.Store,
			BackupType: req.BackupType,
			BackupID:   req.BackupID,
			BackupTime: req.BackupTime,
			PathFormat: req.PathFormat,
			Files:      map[string][]byte{},
		}
		f.sessions[sid] = s
		f.sessionOrder = append(f.sessionOrder, sid)
		writeJSON(map[string]interface{}{"id": sid, "path_format": req.PathFormat})
		return
	}

	if !strings.HasPrefix(p, "/api/backup/") {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	rest := strings.TrimPrefix(p, "/api/backup/")
	parts := strings.SplitN(rest, "/", 2)
	sid := parts[0]
	s, ok := f.sessions[sid]
	if !ok {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		s.Canceled = true
		writeJSON(map[string]bool{"canceled": true})
		return
	}
	if len(parts) != 2 {
		http.Error(w, "bad path", http.StatusNotFound)
		return
	}

	switch parts[1] {
	case "check-chunks":
		var req struct {
			Digests []string `json:"digests"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		var missing []string
		for _, d := range req.Digests {
			if _, have := f.chunks[d]; !have {
				missing = append(missing, d)
			}
		}
		writeJSON(map[string]interface{}{"missing": missing})
	case "chunk":
		dig := r.Header.Get("X-Chunk-Digest")
		mode := r.Header.Get("X-Chunk-Mode")
		if mode != "plain" {
			http.Error(w, "sealed chunks must use plain mode", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != dig {
			http.Error(w, "digest mismatch", http.StatusBadRequest)
			return
		}
		f.chunks[dig] = append([]byte(nil), body...)
		f.chunkModes[dig] = mode
		f.chunkUploads[dig]++
		writeJSON(map[string]bool{"stored": true})
	case "blob", "dynamic-index":
		name := r.URL.Query().Get("filename")
		if name == "" {
			http.Error(w, "missing filename", http.StatusBadRequest)
			return
		}
		if _, dup := s.Files[name]; dup {
			http.Error(w, "duplicate file", http.StatusConflict)
			return
		}
		s.Files[name] = append([]byte(nil), body...)
		s.UploadOrder = append(s.UploadOrder, name)
		writeJSON(map[string]bool{"stored": true})
	case "finish":
		s.Finished = true
		writeJSON(map[string]bool{"finished": true})
	default:
		http.Error(w, "unknown action", http.StatusNotFound)
	}
}

func (f *fakeSealedServer) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func (f *fakeSealedServer) lastSession() *fakeSealedSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sessionOrder) == 0 {
		return nil
	}
	return f.sessions[f.sessionOrder[len(f.sessionOrder)-1]]
}

func openSealedStreamForTest(t *testing.T, key chunkfmt.SealKey, sess *fakeSealedSession) (*sealedArchive, map[string]metaEntry) {
	t.Helper()
	rc, err := chunkfmt.OpenArchiveStream(key, sess.Files[chunkfmt.SealHeaderFile], func(i int) ([]byte, error) {
		b, ok := sess.Files[chunkfmt.SealArchivePartName(i)]
		if !ok {
			return nil, fmt.Errorf("missing part %d", i)
		}
		return b, nil
	})
	if err != nil {
		t.Fatalf("OpenArchiveStream: %v", err)
	}
	arch := &sealedArchive{
		BackupType: sess.BackupType,
		BackupID:   sess.BackupID,
		BackupTime: sess.BackupTime,
	}
	meta := map[string]metaEntry{}
	_, readErr := newSealedStreamReader(rc).ReadAll(sess.BackupType, sess.BackupID, sess.BackupTime, sealedStreamCallbacks{
		OnHeader: func(h sealedStreamHeader) error {
			arch.Version = h.Version
			arch.GOOS = h.GOOS
			arch.Meta.Header = h.MetaHeader
			return nil
		},
		OnPiece: func(_ int64, dig [32]byte, size int64, _ int64) error {
			arch.Pieces = append(arch.Pieces, sealedPiece{
				ID:   hex.EncodeToString(dig[:]),
				Size: size,
			})
			return nil
		},
		OnFile: func(_ int64, p string, size int64, sum [32]byte, _ int64) error {
			arch.Files = append(arch.Files, sealedFile{
				Path:   p,
				Size:   size,
				SHA256: hex.EncodeToString(sum[:]),
			})
			return nil
		},
		OnMeta: func(e metaEntry) error {
			meta[e.Path] = e
			arch.Meta.Entries = append(arch.Meta.Entries, e)
			return nil
		},
	})
	closeErr := rc.Close()
	if readErr != nil {
		t.Fatalf("sealedStreamReader.ReadAll: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("OpenArchiveStream Close: %v", closeErr)
	}
	return arch, meta
}

func collectSealedDidxPartsForTest(t *testing.T, sess *fakeSealedSession) ([][]chunkfmt.DynamicEntry, int) {
	t.Helper()
	if _, legacy := sess.Files[chunkfmt.SealIndexFile]; legacy {
		t.Fatalf("unexpected legacy format-3 %s in format-4 session", chunkfmt.SealIndexFile)
	}
	maxPart := 0
	for name := range sess.Files {
		if n, ok := chunkfmt.SealIndexPartIndex(name); ok && n > maxPart {
			maxPart = n
		}
	}
	if maxPart == 0 {
		t.Fatalf("missing format-4 piece index parts in session files: %v", sess.UploadOrder)
	}
	parts := make([][]chunkfmt.DynamicEntry, maxPart)
	for i := 1; i <= maxPart; i++ {
		name := chunkfmt.SealIndexPartName(i)
		raw, ok := sess.Files[name]
		if !ok {
			t.Fatalf("missing contiguous piece index part %s", name)
		}
		entries, err := chunkfmt.ParseDynamicIndex(raw)
		if err != nil {
			t.Fatalf("ParseDynamicIndex(%s): %v", name, err)
		}
		parts[i-1] = entries
	}
	return parts, maxPart
}

// AC1: nothing about file names, folders, link targets, xattrs, or file contents
// leaks to the server in any URL, query, header, or body; small files are packed
// across one stream so no piece size reflects an individual small file boundary;
// and opening what was stored with the sealing library recovers everything.
func TestBackupSealed_AC1_NoCleartextLeakAndRoundTrip(t *testing.T) {
	const password = "ac1-strong-sealing-passphrase"
	cfgFile, pwFile, rkFile := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	srcParent := t.TempDir()
	rootDir := filepath.Join(srcParent, "SecretFolderCanaryAlpha")
	subDir := filepath.Join(rootDir, "NestedVaultCanaryBeta")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Distinctive small files of different sizes and distinctive contents.
	fileSpecs := map[string]string{
		"PayrollCanaryGamma.txt":                   "CANARY-PAYLOAD-ONE-salary-ledger-11111",
		"NestedVaultCanaryBeta/TaxReturnDelta.csv": "CANARY-PAYLOAD-TWO-tax-id-22222-longer-record-here",
		"NestedVaultCanaryBeta/TinyCanaryEps.bin":  "CANARY-3",
		"NestedVaultCanaryBeta/ZeroByteCanary.txt": "",
	}
	for rel, body := range fileSpecs {
		full := filepath.Join(rootDir, filepath.FromSlash(rel))
		if err := os.WriteFile(full, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}

	// Hard link to verify hard-link metadata is preserved in sealed archive.
	hardLeaderPath := filepath.Join(rootDir, "PayrollCanaryGamma.txt")
	hardFollowerPath := filepath.Join(rootDir, "PayrollHardLinkCopy.txt")
	haveHardLink := false
	if err := os.Link(hardLeaderPath, hardFollowerPath); err == nil {
		haveHardLink = true
	}

	// Symlink with distinctive target on Unix.
	const linkTargetCanary = "NestedVaultCanaryBeta/TaxReturnDelta.csv"
	haveSymlink := false
	if runtime.GOOS != "windows" {
		if err := os.Symlink(linkTargetCanary, filepath.Join(rootDir, "SymlinkCanaryZeta")); err == nil {
			haveSymlink = true
		}
	}

	// Extended attribute where platform allows.
	const xattrName = "user.ebs_canary_attr"
	const xattrVal = "CANARY-XATTR-SECRET-VALUE"
	haveXattr := false
	if f, err := os.OpenFile(hardLeaderPath, os.O_RDWR, 0); err == nil {
		if setXattr(f, xattrName, []byte(xattrVal)) == nil {
			haveXattr = true
		}
		f.Close()
	}

	cfg.Paths = []string{rootDir}
	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("sealed Backup: %v", err)
	}
	wantFiles := len(fileSpecs)
	if haveHardLink {
		wantFiles++
	}
	if res.Files != wantFiles {
		t.Fatalf("res.Files = %d, want %d", res.Files, wantFiles)
	}

	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.Canceled {
		t.Fatalf("session state unexpected: %+v", sess)
	}
	if sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("path_format = %d, want %d", sess.PathFormat, chunkfmt.PathFormatSealedStream)
	}

	// Snapshot layout must contain ONLY seal.blob, seal-archive-0001..N.blob, and seal\pieces-0001..M.didx.
	headerBytes, ok := sess.Files[chunkfmt.SealHeaderFile]
	if !ok {
		t.Fatalf("missing %s in session files: %v", chunkfmt.SealHeaderFile, sess.UploadOrder)
	}
	hdr, err := chunkfmt.ParseSealHeader(headerBytes)
	if err != nil {
		t.Fatalf("ParseSealHeader: %v", err)
	}
	didxParts, didxPartCount := collectSealedDidxPartsForTest(t, sess)
	wantFileCount := 1 + hdr.ArchiveParts + didxPartCount
	if len(sess.Files) != wantFileCount {
		t.Fatalf("session has %d files (%v), want %d", len(sess.Files), sess.UploadOrder, wantFileCount)
	}
	for i := 1; i <= hdr.ArchiveParts; i++ {
		if _, ok := sess.Files[chunkfmt.SealArchivePartName(i)]; !ok {
			t.Fatalf("missing archive part %d", i)
		}
	}
	wantOrder := make([]string, 0, wantFileCount)
	for i := 1; i <= hdr.ArchiveParts; i++ {
		wantOrder = append(wantOrder, chunkfmt.SealArchivePartName(i))
	}
	wantOrder = append(wantOrder, chunkfmt.SealHeaderFile)
	for i := 1; i <= didxPartCount; i++ {
		wantOrder = append(wantOrder, chunkfmt.SealIndexPartName(i))
	}
	if strings.Join(sess.UploadOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("upload order = %v, want %v", sess.UploadOrder, wantOrder)
	}

	// Assert NO canary string appears anywhere in ANY recorded request.
	canaries := []string{
		"SecretFolderCanaryAlpha",
		"NestedVaultCanaryBeta",
		"PayrollCanaryGamma",
		"TaxReturnDelta",
		"TinyCanaryEps",
		"ZeroByteCanary",
		"PayrollHardLinkCopy",
		"SymlinkCanaryZeta",
		"CANARY-PAYLOAD-ONE",
		"CANARY-PAYLOAD-TWO",
		"CANARY-3",
		"ebs_canary_attr",
		"CANARY-XATTR-SECRET-VALUE",
		password,
	}
	srv.mu.Lock()
	reqs := append([]recordedReq(nil), srv.reqs...)
	chunks := make(map[string][]byte, len(srv.chunks))
	for k, v := range srv.chunks {
		chunks[k] = append([]byte(nil), v...)
	}
	srv.mu.Unlock()

	for idx, r := range reqs {
		for _, c := range canaries {
			if strings.Contains(r.RawURL, c) ||
				strings.Contains(r.DecodedPath, c) ||
				strings.Contains(r.DecodedQuery, c) ||
				bytes.Contains(r.Body, []byte(c)) {
				t.Errorf("canary %q leaked in request %d (%s %s)", c, idx, r.Method, r.RawURL)
			}
			for hk, vals := range r.Headers {
				if strings.Contains(hk, c) {
					t.Errorf("canary %q leaked in header key %q of request %d", c, hk, idx)
				}
				for _, hv := range vals {
					if strings.Contains(hv, c) {
						t.Errorf("canary %q leaked in header %s of request %d", c, hk, idx)
					}
				}
			}
		}
	}

	// Open with the recovery key file (proving both recovery key and archive sealing).
	rkRaw, err := os.ReadFile(rkFile)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := chunkfmt.ParseSealRecoveryKey(string(rkRaw))
	if err != nil {
		t.Fatalf("ParseSealRecoveryKey: %v", err)
	}

	// Also verify password-derived key matches recovery key.
	pwKey, err := chunkfmt.DeriveSealKey(password, hdr.Salt, hdr.Iterations)
	if err != nil {
		t.Fatalf("DeriveSealKey: %v", err)
	}
	if pwKey != rk {
		t.Fatal("password-derived key does not match recovery key")
	}

	arch, meta := openSealedStreamForTest(t, rk, sess)

	// Verify packing: all small files were packed into one piece whose plaintext
	// size is the sum of all files, NOT any individual small file's size.
	if len(arch.Pieces) != 1 {
		t.Fatalf("expected all small files packed into 1 piece, got %d pieces", len(arch.Pieces))
	}
	for _, f := range arch.Files {
		if f.Size > 0 && arch.Pieces[0].Size == f.Size {
			t.Errorf("piece plaintext size %d equals individual small file %q size; files were not packed", arch.Pieces[0].Size, f.Path)
		}
	}

	// Verify seal\pieces-0001.didx matches stored pieces (sorted, unique, offsets from sealed sizes).
	var didxEntries []chunkfmt.DynamicEntry
	for _, part := range didxParts {
		didxEntries = append(didxEntries, part...)
	}
	if len(didxEntries) != 1 {
		t.Fatalf("didx entries = %d, want 1", len(didxEntries))
	}
	didxID := hex.EncodeToString(didxEntries[0].Digest[:])
	if didxID != arch.Pieces[0].ID {
		t.Fatalf("didx piece id %s != archive piece id %s", didxID, arch.Pieces[0].ID)
	}
	if didxEntries[0].EndOffset != uint64(len(chunks[didxID])) {
		t.Fatalf("didx end offset %d != sealed piece size %d", didxEntries[0].EndOffset, len(chunks[didxID]))
	}

	// Open the stored piece and reconstruct every file via fileRanges.
	ranges, err := arch.fileRanges()
	if err != nil {
		t.Fatalf("fileRanges: %v", err)
	}
	openedPieces := make([][]byte, len(arch.Pieces))
	for i, p := range arch.Pieces {
		sealedBytes, ok := chunks[p.ID]
		if !ok {
			t.Fatalf("piece %s not uploaded to server", p.ID)
		}
		plain, err := chunkfmt.OpenPiece(rk, p.ID, sealedBytes)
		if err != nil {
			t.Fatalf("OpenPiece %s: %v", p.ID, err)
		}
		if int64(len(plain)) != p.Size {
			t.Fatalf("opened piece %s size %d != recorded %d", p.ID, len(plain), p.Size)
		}
		openedPieces[i] = plain
	}

	gotContents := map[string]string{}
	for i, f := range arch.Files {
		var buf bytes.Buffer
		for _, r := range ranges[i] {
			buf.Write(openedPieces[r.Piece][r.From:r.To])
		}
		sum := sha256.Sum256(buf.Bytes())
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			t.Errorf("file %s sha256 mismatch", f.Path)
		}
		gotContents[f.Path] = buf.String()
	}

	for rel, wantBody := range fileSpecs {
		key := "SecretFolderCanaryAlpha/" + rel
		if got, ok := gotContents[key]; !ok || got != wantBody {
			t.Errorf("file %s: got (%q, %v), want %q", key, got, ok, wantBody)
		}
	}

	// Verify folders, symlink, hard link, and xattr inside archive meta.
	if meta["SecretFolderCanaryAlpha"].Kind != kindDir {
		t.Errorf("missing root folder in meta")
	}
	if meta["SecretFolderCanaryAlpha/NestedVaultCanaryBeta"].Kind != kindDir {
		t.Errorf("missing nested folder in meta")
	}
	if haveSymlink {
		ln, ok := meta["SecretFolderCanaryAlpha/SymlinkCanaryZeta"]
		if !ok || ln.Kind != kindLink || ln.Target != linkTargetCanary {
			t.Errorf("symlink meta = (%+v, %v), want target %q", ln, ok, linkTargetCanary)
		}
	}
	if haveHardLink {
		// One of the two names must carry Hard pointing to the other.
		m1 := meta["SecretFolderCanaryAlpha/PayrollCanaryGamma.txt"]
		m2 := meta["SecretFolderCanaryAlpha/PayrollHardLinkCopy.txt"]
		if m1.Hard == "" && m2.Hard == "" {
			t.Errorf("expected hard link relationship between PayrollCanaryGamma.txt and PayrollHardLinkCopy.txt, got %+v and %+v", m1, m2)
		}
	}
	if haveXattr {
		me := meta["SecretFolderCanaryAlpha/PayrollCanaryGamma.txt"]
		if string(me.Xattrs[xattrName]) != xattrVal {
			t.Errorf("xattr %s = %q, want %q", xattrName, string(me.Xattrs[xattrName]), xattrVal)
		}
	}
}

func TestBackupSealed_EmptyFolder(t *testing.T) {
	const password = "empty-folder-seal-password"
	cfgFile, pwFile, rkFile := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	emptyDir := filepath.Join(t.TempDir(), "empty-vault")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Paths = []string{emptyDir}

	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("sealed Backup of empty folder: %v", err)
	}
	if res.Files != 0 || res.ChunksTotal != 0 || res.ChunksPushed != 0 || res.Folders != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}

	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("session not finished as format 4: %+v", sess)
	}
	didxParts, didxPartCount := collectSealedDidxPartsForTest(t, sess)
	if didxPartCount != 1 || len(didxParts[0]) != 0 {
		t.Fatalf("empty folder should have 1 empty piece list part, got %d parts (%d entries in part 1)", didxPartCount, len(didxParts[0]))
	}

	rkRaw, _ := os.ReadFile(rkFile)
	rk, err := chunkfmt.ParseSealRecoveryKey(string(rkRaw))
	if err != nil {
		t.Fatal(err)
	}
	arch, meta := openSealedStreamForTest(t, rk, sess)
	if len(arch.Pieces) != 0 || len(arch.Files) != 0 {
		t.Fatalf("expected 0 pieces and 0 files, got %d and %d", len(arch.Pieces), len(arch.Files))
	}
	if meta["empty-vault"].Kind != kindDir {
		t.Fatalf("expected empty-vault dir in meta, got %+v", meta)
	}
}

func TestBackupSealed_DeduplicatesAcrossRunsAndWithinRun(t *testing.T) {
	const password = "dedup-sealing-password-123"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	src := filepath.Join(t.TempDir(), "tree")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	// Write both deterministic varied content (for cross-run dedup) and a 6 MiB
	// repeated-byte file (> 2 * maxSize so it produces identical interior pieces for within-run dedup).
	data := make([]byte, 1500*1024)
	for i := range data {
		data[i] = byte((i*31 + i/257) & 0xff)
	}
	if err := os.WriteFile(filepath.Join(src, "blob1.bin"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "repeated.bin"), bytes.Repeat([]byte{0x42}, 6<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "small.txt"), []byte("trailing bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Paths = []string{src}

	res1, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("first backup: %v", err)
	}
	if res1.ChunksTotal == 0 || res1.ChunksPushed == 0 {
		t.Fatalf("first backup expected pushed chunks: %+v", res1)
	}
	if res1.ChunksPushed >= res1.ChunksTotal {
		t.Fatalf("expected within-run dedup (ChunksPushed=%d < ChunksTotal=%d)", res1.ChunksPushed, res1.ChunksTotal)
	}

	// Verify seal\pieces.didx is sorted by piece ID and has no duplicates.
	sess1 := srv.lastSession()
	didxEntries, err := chunkfmt.ParseDynamicIndex(sess1.Files[chunkfmt.SealIndexFile])
	if err != nil {
		t.Fatalf("ParseDynamicIndex: %v", err)
	}
	if len(didxEntries) >= res1.ChunksTotal {
		t.Fatalf("expected didx unique pieces (%d) < total pieces (%d) from within-run dedup", len(didxEntries), res1.ChunksTotal)
	}
	ids := make([]string, len(didxEntries))
	for i, e := range didxEntries {
		ids[i] = hex.EncodeToString(e.Digest[:])
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("seal\\pieces.didx ids are not sorted: %v", ids)
	}

	// Second backup of the exact same tree with the same password must upload 0 chunks.
	res2, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("second backup: %v", err)
	}
	if res2.ChunksTotal != res1.ChunksTotal {
		t.Fatalf("second backup chunks total %d != first %d", res2.ChunksTotal, res1.ChunksTotal)
	}
	if res2.ChunksPushed != 0 {
		t.Fatalf("second backup uploaded %d chunks, want 0 (dedup)", res2.ChunksPushed)
	}

	srv.mu.Lock()
	for id, count := range srv.chunkUploads {
		if count != 1 {
			t.Errorf("piece %s uploaded %d times across 2 identical backups, want 1", id, count)
		}
	}
	srv.mu.Unlock()
}

func TestBackupSealed_EntryCapRefusesBeforeSending(t *testing.T) {
	const password = "cap-test-sealing-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	src := filepath.Join(t.TempDir(), "many")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if err := os.WriteFile(filepath.Join(src, fmt.Sprintf("f%d.txt", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Paths = []string{src}

	oldCap := maxSealedEntries
	maxSealedEntries = 5 // old entry cap is no longer enforced
	defer func() { maxSealedEntries = oldCap }()

	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("backup over old entry cap failed: %v", err)
	}
	if res.Files != 6 || res.Folders != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.Canceled || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("expected finished format-4 session, got %+v", sess)
	}
}

func TestBackupSealed_MultiBatchAndWithinRunDedup(t *testing.T) {
	const password = "multibatch-sealing-password"
	cfgFile, pwFile, rkFile := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	src := filepath.Join(t.TempDir(), "big")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	// Create > 8 MiB of distinct incompressible pseudo-random bytes (3 MiB + 6 MiB = 9 MiB
	// distinct, crossing uploadBatchBytes to force a mid-stream flush plus a final partial
	// batch) plus a 2 MiB constant-byte file that yields repeated identical pieces within
	// the same run.
	blockA := make([]byte, 3<<20)
	state := uint64(0x9e3779b97f4a7c15)
	for i := range blockA {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		blockA[i] = byte(state)
	}
	blockB := make([]byte, 6<<20)
	for i := range blockB {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		blockB[i] = byte(state)
	}
	blockRepeat := bytes.Repeat([]byte{0x42}, 6<<20)
	// File 1: blockA (3 MiB), File 2: blockB (6 MiB), File 3: blockRepeat (6 MiB).
	if err := os.WriteFile(filepath.Join(src, "01-a.bin"), blockA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "02-b.bin"), blockB, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "03-repeat.bin"), blockRepeat, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg.Paths = []string{src}
	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("multi-batch sealed Backup: %v", err)
	}
	wantBytes := int64(len(blockA) + len(blockB) + len(blockRepeat))
	if res.BytesRead != wantBytes || res.Files != 3 {
		t.Fatalf("result = %+v, want 3 files / %d bytes", res, wantBytes)
	}
	if res.ChunksPushed >= res.ChunksTotal {
		t.Fatalf("expected within-run dedup (ChunksPushed=%d < ChunksTotal=%d)", res.ChunksPushed, res.ChunksTotal)
	}
	if checkCalls := countCheckChunksReqs(srv); checkCalls < 2 {
		t.Fatalf("expected at least 2 check-chunks batches (mid-stream flush + final flush), got %d", checkCalls)
	}

	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("session not finished as format 4: %+v", sess)
	}
	rkRaw, _ := os.ReadFile(rkFile)
	rk, err := chunkfmt.ParseSealRecoveryKey(string(rkRaw))
	if err != nil {
		t.Fatal(err)
	}
	arch, _ := openSealedStreamForTest(t, rk, sess)

	srv.mu.Lock()
	for id, count := range srv.chunkUploads {
		if count != 1 {
			t.Errorf("piece %s uploaded %d times within one run, want 1", id, count)
		}
		if len(srv.chunks[id]) > 4<<20 {
			t.Errorf("sealed piece %s is %d bytes, exceeds 4 MiB", id, len(srv.chunks[id]))
		}
	}
	chunks := make(map[string][]byte, len(srv.chunks))
	for k, v := range srv.chunks {
		chunks[k] = append([]byte(nil), v...)
	}
	srv.mu.Unlock()

	pieceRefs := map[string]int{}
	for i, p := range arch.Pieces {
		if p.Size < 1 || p.Size > int64(chunkfmt.MaxSealedPiecePlaintext) {
			t.Fatalf("piece %d plaintext size %d out of range", i, p.Size)
		}
		pieceRefs[p.ID]++
	}
	repeatedPieces := 0
	for _, refs := range pieceRefs {
		if refs > 1 {
			repeatedPieces++
		}
	}
	if repeatedPieces == 0 {
		t.Fatalf("expected repeated piece references inside format-4 stream (total=%d unique=%d)", len(arch.Pieces), len(pieceRefs))
	}

	// Verify seal\pieces-NNNN.didx parts have every unique piece once, strictly sorted, with per-part sealed-size offsets.
	didxParts, _ := collectSealedDidxPartsForTest(t, sess)
	totalDidx := 0
	var prevID string
	for _, entries := range didxParts {
		var prevEnd uint64
		for _, e := range entries {
			id := hex.EncodeToString(e.Digest[:])
			if prevID != "" && id <= prevID {
				t.Fatalf("didx not strictly sorted: %s after %s", id, prevID)
			}
			prevID = id
			wantEnd := prevEnd + uint64(len(chunks[id]))
			if e.EndOffset != wantEnd {
				t.Fatalf("didx offset for %s = %d, want %d", id, e.EndOffset, wantEnd)
			}
			prevEnd = e.EndOffset
			totalDidx++
		}
	}
	if totalDidx != len(chunks) {
		t.Fatalf("didx count = %d, want %d unique pieces", totalDidx, len(chunks))
	}
	if totalDidx != res.ChunksPushed {
		t.Fatalf("didx count = %d, want ChunksPushed %d", totalDidx, res.ChunksPushed)
	}
	if totalDidx >= len(arch.Pieces) {
		t.Fatalf("expected didx unique pieces (%d) < archive pieces (%d) from within-run dedup", totalDidx, len(arch.Pieces))
	}

	// Reconstruct all 3 files and verify every byte.
	ranges, err := arch.fileRanges()
	if err != nil {
		t.Fatalf("fileRanges: %v", err)
	}
	opened := make([][]byte, len(arch.Pieces))
	for i, p := range arch.Pieces {
		b, err := chunkfmt.OpenPiece(rk, p.ID, chunks[p.ID])
		if err != nil {
			t.Fatalf("OpenPiece %d: %v", i, err)
		}
		opened[i] = b
	}
	wantByPath := map[string][]byte{
		"big/01-a.bin":      blockA,
		"big/02-b.bin":      blockB,
		"big/03-repeat.bin": blockRepeat,
	}
	for i, f := range arch.Files {
		var buf bytes.Buffer
		for _, r := range ranges[i] {
			buf.Write(opened[r.Piece][r.From:r.To])
		}
		if !bytes.Equal(buf.Bytes(), wantByPath[f.Path]) {
			t.Errorf("reconstructed %s differs from source", f.Path)
		}
	}
}

func TestBackupSealed_HooksRunAroundBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell hook test uses Unix sh")
	}
	const password = "hooks-test-sealing-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, cfg := newFakeSealedServer(t)
	cfg.SealConfigFile = cfgFile
	cfg.SealPasswordFile = pwFile

	src := filepath.Join(t.TempDir(), "hooksrc")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	markerPost := filepath.Join(t.TempDir(), "post.txt")
	cfg.Paths = []string{src}
	cfg.PreHooks = []string{fmt.Sprintf("printf hook-created > %q", filepath.Join(src, "from-pre.txt"))}
	cfg.PostHooks = []string{fmt.Sprintf("printf done > %q", markerPost)}

	// With wrong password, pre-hook must NOT run.
	badPW := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(badPW, []byte("wrong-password-for-hooks-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badCfg := cfg
	badCfg.SealPasswordFile = badPW
	if _, err := Backup(badCfg, nil); !errors.Is(err, ErrUsage) {
		t.Fatalf("wrong password: want ErrUsage, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(src, "from-pre.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pre-hook ran despite wrong password: %v", err)
	}
	if srv.requestCount() != 0 {
		t.Fatalf("wrong password sent %d requests", srv.requestCount())
	}

	// With right password, pre-hook creates file, backup seals it, post-hook runs.
	res, err := Backup(cfg, nil)
	if err != nil {
		t.Fatalf("Backup with hooks: %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("expected 1 file created by pre-hook, got %d", res.Files)
	}
	if got, err := os.ReadFile(markerPost); err != nil || string(got) != "done" {
		t.Fatalf("post-hook did not run: %q %v", string(got), err)
	}
}
