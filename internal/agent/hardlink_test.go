package agent

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// loopServer takes a real Backup and serves it back to a real Restore, so a
// test can follow a folder all the way round.
type loopServer struct {
	rs restoreServer
}

func newLoop(t *testing.T) (*loopServer, Config) {
	t.Helper()
	ls := &loopServer{rs: restoreServer{
		manifest: &chunkfmt.Manifest{PathFormat: chunkfmt.PathFormatEscaped},
		didx:     map[string][]byte{}, chunks: map[string][]byte{},
	}}
	ok := func(w http.ResponseWriter, data any) {
		b, _ := json.Marshal(map[string]any{"success": true, "data": data})
		w.Write(b)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/backup", func(w http.ResponseWriter, r *http.Request) {
		ok(w, map[string]any{"id": "s1", "path_format": chunkfmt.PathFormatEscaped})
	})
	mux.HandleFunc("/api/backup/s1/check-chunks", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Digests []string }
		json.NewDecoder(r.Body).Decode(&in)
		var missing []string
		for _, d := range in.Digests {
			if _, have := ls.rs.chunks[d]; !have {
				missing = append(missing, d)
			}
		}
		ok(w, map[string]any{"missing": missing})
	})
	mux.HandleFunc("/api/backup/s1/chunk", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		plain, err := chunkfmt.DecompressChunk(body)
		if err != nil {
			t.Error(err)
		}
		ls.rs.chunks[r.Header.Get("X-Chunk-Digest")] = plain
	})
	mux.HandleFunc("/api/backup/s1/finish", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/api/backup/s1/", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("filename")
		body, _ := io.ReadAll(r.Body)
		ls.rs.didx[name] = body
		sum := sha256.Sum256(body)
		ls.rs.manifest.Files = append(ls.rs.manifest.Files, chunkfmt.ManifestFile{Filename: name, CSum: hex.EncodeToString(sum[:])})
	})
	mux.Handle("/api/reader/", ls.rs.handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	savedB, savedR := newBackupClient, newRestoreClient
	t.Cleanup(func() { newBackupClient, newRestoreClient = savedB, savedR })
	mk := func(host string, port int, token, pinned string, allowPrivate bool) *client {
		c := newClient(host, port, token, pinned, allowPrivate)
		c.baseURL, c.http = srv.URL, srv.Client()
		return c
	}
	newBackupClient, newRestoreClient = mk, mk
	return ls, Config{Host: "test", Datastore: "ds", BackupID: "host1"}
}

// metaOfBackup reads back the metadata the backup stored.
func (ls *loopServer) metaOfBackup(t *testing.T) map[string]metaEntry {
	t.Helper()
	var readers []io.Reader
	for i := 0; ; i++ {
		b, ok := ls.rs.didx[metaPartName(i)]
		if !ok {
			break
		}
		readers = append(readers, strings.NewReader(string(b)))
	}
	_, m, err := decodeMeta(io.MultiReader(readers...))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func linkCountOf(t *testing.T, p string) uint64 {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, err := linkCount(f)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func sameFileAt(t *testing.T, a, b string) bool {
	t.Helper()
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	if err1 != nil || err2 != nil {
		t.Fatalf("stat %s, %s: %v %v", a, b, err1, err2)
	}
	return os.SameFile(fa, fb)
}

// makeTree builds data/{one,two,sub/three} as hard links of one file, and
// data/other as a file of its own with the same text.
func makeTree(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Skipf("hard links not available here: %v", err)
		}
	}
	must(os.WriteFile(filepath.Join(src, "one"), []byte("shared contents"), 0o640))
	must(os.Link(filepath.Join(src, "one"), filepath.Join(src, "two")))
	must(os.Link(filepath.Join(src, "one"), filepath.Join(src, "sub", "three")))
	must(os.WriteFile(filepath.Join(src, "other"), []byte("shared contents"), 0o640))
	return src
}

// AC1, AC8: three names for one file come back as one file with three names,
// and a separate file with the same text stays separate.
func TestHardLinksRoundTrip(t *testing.T) {
	src := makeTree(t)
	ls, cfg := newLoop(t)
	cfg.Paths = []string{src}
	br, err := Backup(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := ls.metaOfBackup(t)
	if m["data/one"].Hard != "" || m["data/two"].Hard != "data/one" || m["data/sub/three"].Hard != "data/one" || m["data/other"].Hard != "" {
		t.Fatalf("backup recorded h as %q %q %q %q", m["data/one"].Hard, m["data/two"].Hard, m["data/sub/three"].Hard, m["data/other"].Hard)
	}
	dest := t.TempDir()
	res, err := Restore(cfg, br.Timestamp, dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(dest, "data")
	if !sameFileAt(t, filepath.Join(d, "one"), filepath.Join(d, "two")) || !sameFileAt(t, filepath.Join(d, "one"), filepath.Join(d, "sub", "three")) {
		t.Fatal("the three names are not one file")
	}
	if sameFileAt(t, filepath.Join(d, "one"), filepath.Join(d, "other")) {
		t.Fatal("a separate file was linked")
	}
	if n := linkCountOf(t, filepath.Join(d, "one")); n != 3 {
		t.Fatalf("link count %d, want 3", n)
	}
	if res.Files != 4 || res.HardLinks != 2 || res.BytesWritten != int64(2*len("shared contents")) {
		t.Fatalf("result %+v", res)
	}
	// Nothing but the restored tree is left in the folder.
	left, _ := filepath.Glob(filepath.Join(d, "*", ".ebs-*"))
	top, _ := filepath.Glob(filepath.Join(d, ".ebs-*"))
	if len(left)+len(top) > 0 {
		t.Fatalf("temporary names left: %v %v", left, top)
	}
}

// A file that changed between the reads of two names is not marked: both stay
// separate files.
func TestChangedFileIsNotMarkedAsHardLink(t *testing.T) {
	rec := &metaRecorder{}
	id := fileID{1, 2}
	a := []chunkfmt.DynamicEntry{{EndOffset: 3, Digest: [32]byte{1}}}
	b := []chunkfmt.DynamicEntry{{EndOffset: 4, Digest: [32]byte{2}}}
	rec.noteHardLink("x/a", id, 2, a)
	rec.noteHardLink("x/b", id, 2, b)
	rec.noteHardLink("x/c", id, 2, a)
	rec.noteHardLink("x/solo", fileID{1, 3}, 1, a)
	for _, p := range []string{"x/a", "x/b", "x/c", "x/solo"} {
		rec.add(metaEntry{Path: p, Kind: kindFile})
	}
	rec.settleHardLinks()
	got := map[string]string{}
	for _, e := range rec.entries {
		got[e.Path] = e.Hard
	}
	if got["x/a"] != "" || got["x/b"] != "" || got["x/c"] != "x/a" || got["x/solo"] != "" {
		t.Fatalf("h = %v", got)
	}
}

// A real identity read gives the same answer for two names of one file.
func TestFileIdentityMatchesForLinkedNames(t *testing.T) {
	src := makeTree(t)
	var ids [3]fileID
	var counts [3]uint64
	for i, n := range []string{"one", "two", "other"} {
		f, err := os.Open(filepath.Join(src, n))
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		ids[i], counts[i], ok = fileIdentity(f)
		f.Close()
		if !ok {
			t.Skip("this file system gives no file identity")
		}
	}
	if ids[0] != ids[1] || ids[0] == ids[2] || counts[0] != 3 || counts[2] != 1 {
		t.Fatalf("ids %v counts %v", ids, counts)
	}
}

// hardMeta is a backup of names one, two and (when withThird) sub/three, all
// one file, kept with permissions or not.
func hardBackup(withMode bool, extra ...metaEntry) metaBackup {
	m := func(p, h string) metaEntry {
		e := metaEntry{Path: p, Kind: kindFile, Hard: h}
		if withMode {
			e.Mode = u32(0o640)
		}
		return e
	}
	meta := []metaEntry{
		{Path: "data", Kind: kindDir}, {Path: "data/sub", Kind: kindDir},
		m("data/one", ""), m("data/two", "data/one"), m("data/sub/three", "data/two"),
	}
	return metaBackup{
		files: map[string]string{"data/one": "same", "data/two": "same", "data/sub/three": "same"},
		meta:  append(meta, extra...),
	}
}

func restoreInto(t *testing.T, b metaBackup, dest string, overwrite bool) (*RestoreResult, error) {
	t.Helper()
	cfg := newRestoreTest(t, b.server(t))
	cfg.Overwrite = overwrite
	return Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
}

func assertOneFile(t *testing.T, dest string, names ...string) {
	t.Helper()
	for _, n := range names[1:] {
		if !sameFileAt(t, filepath.Join(dest, names[0]), filepath.Join(dest, n)) {
			t.Fatalf("%s and %s are not one file", names[0], n)
		}
	}
	if got := linkCountOf(t, filepath.Join(dest, names[0])); int(got) != len(names) {
		t.Fatalf("link count %d, want %d", got, len(names))
	}
}

// AC5: -overwrite onto a folder restored with links, with permissions kept
// (each name replaced by rename) and without (written in place). The chain
// two -> one works too.
func TestOverwriteOntoLinkedFolderLinksAgain(t *testing.T) {
	for _, withMode := range []bool{true, false} {
		dest := t.TempDir()
		b := hardBackup(withMode)
		if _, err := restoreInto(t, b, dest, false); err != nil {
			t.Fatal(err)
		}
		assertOneFile(t, dest, "data/one", "data/two", "data/sub/three")
		for i := 0; i < 2; i++ {
			res, err := restoreInto(t, b, dest, true)
			if err != nil {
				t.Fatalf("withMode=%v pass %d: %v", withMode, i, err)
			}
			assertOneFile(t, dest, "data/one", "data/two", "data/sub/three")
			if res.HardLinks != 2 {
				t.Fatalf("withMode=%v: %+v", withMode, res)
			}
		}
		// Names that were separate files before are linked by the overwrite.
		dest2 := t.TempDir()
		os.MkdirAll(filepath.Join(dest2, "data", "sub"), 0o755)
		for _, n := range []string{"data/one", "data/two", "data/sub/three"} {
			os.WriteFile(filepath.Join(dest2, n), []byte("old"), 0o600)
		}
		if _, err := restoreInto(t, b, dest2, true); err != nil {
			t.Fatal(err)
		}
		assertOneFile(t, dest2, "data/one", "data/two", "data/sub/three")
		if got, _ := os.ReadFile(filepath.Join(dest2, "data/sub/three")); string(got) != "same" {
			t.Fatalf("contents %q", got)
		}
		left, _ := filepath.Glob(filepath.Join(dest2, "data", ".ebs-*"))
		if len(left) > 0 {
			t.Fatalf("temporary names left: %v", left)
		}
	}
}

// Two names that differ only by case, linked on purpose, are no clash where
// the folder tells case apart.
func TestLinkedNamesThatDifferByCaseAreNoClash(t *testing.T) {
	dir := t.TempDir()
	if caseInsensitive(openTestRoot(t, dir)) {
		t.Skip("this file system ignores case")
	}
	b := metaBackup{
		files: map[string]string{"A": "x", "a": "x"},
		meta:  []metaEntry{{Path: "A", Kind: kindFile}, {Path: "a", Kind: kindFile, Hard: "A"}},
	}
	for i := 0; i < 2; i++ {
		if _, err := restoreInto(t, b, dir, i > 0); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
		assertOneFile(t, dir, "A", "a")
	}
}

// AC4: an "h" that names something outside the backup, a folder, a link, a
// file with no contents, or a loop is refused before anything is written.
func TestTamperedHardLinkNamesAreRefused(t *testing.T) {
	cases := map[string][]metaEntry{
		"outside":   {{Path: "f", Kind: kindFile, Hard: "other/file"}},
		"escape":    {{Path: "f", Kind: kindFile, Hard: "../../etc/passwd"}},
		"absolute":  {{Path: "f", Kind: kindFile, Hard: "/etc/passwd"}},
		"self":      {{Path: "f", Kind: kindFile, Hard: "f"}},
		"folder":    {{Path: "f", Kind: kindFile, Hard: "d"}, {Path: "d", Kind: kindDir}},
		"link":      {{Path: "f", Kind: kindFile, Hard: "l"}, {Path: "l", Kind: kindLink, Target: "g"}},
		"cycle":     {{Path: "f", Kind: kindFile, Hard: "g"}, {Path: "g", Kind: kindFile, Hard: "f"}},
		"on-folder": {{Path: "d", Kind: kindDir, Hard: "f"}},
		"no-body":   {{Path: "f", Kind: kindFile, Hard: "ghost"}, {Path: "ghost", Kind: kindFile}},
	}
	for name, meta := range cases {
		t.Run(name, func(t *testing.T) {
			b := metaBackup{files: map[string]string{"f": "x", "g": "x"}, meta: meta}
			dest := t.TempDir()
			if _, err := restoreInto(t, b, dest, false); err == nil || !strings.Contains(err.Error(), "refusing to restore") {
				t.Fatalf("err = %v", err)
			}
			if left, _ := os.ReadDir(dest); len(left) != 0 {
				t.Fatalf("something was written: %v", left)
			}
		})
	}
}

// A name whose index differs from its first name's is not linked: it comes
// back from its own index.
func TestDifferentIndexIsRestoredAsSeparateFile(t *testing.T) {
	b := metaBackup{
		files: map[string]string{"a": "first", "b": "second"},
		meta:  []metaEntry{{Path: "a", Kind: kindFile}, {Path: "b", Kind: kindFile, Hard: "a"}},
	}
	dest := t.TempDir()
	res, err := restoreInto(t, b, dest, false)
	if err != nil {
		t.Fatal(err)
	}
	if sameFileAt(t, filepath.Join(dest, "a"), filepath.Join(dest, "b")) || res.HardLinks != 0 {
		t.Fatal("different contents were linked")
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "b")); string(got) != "second" {
		t.Fatalf("b = %q", got)
	}
}

// AC6: a file system that cannot link (or a name on another file system) gives
// separate files, with the first name's metadata, and the result says so.
func TestNoHardLinksOnThisFileSystemGivesSeparateFiles(t *testing.T) {
	for name, linkErr := range map[string]error{"unsupported": syscall.ENOTSUP, "other-device": errCross()} {
		t.Run(name, func(t *testing.T) {
			saved := rootLink
			t.Cleanup(func() { rootLink = saved })
			rootLink = func(*os.Root, string, string) error { return &os.LinkError{Op: "link", Err: linkErr} }
			b := hardBackup(true)
			dest := t.TempDir()
			os.MkdirAll(filepath.Join(dest, "data", "sub"), 0o755)
			os.WriteFile(filepath.Join(dest, "data", "two"), []byte("old"), 0o600)
			res, err := restoreInto(t, b, dest, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"data/one", "data/two", "data/sub/three"} {
				if got, _ := os.ReadFile(filepath.Join(dest, n)); string(got) != "same" {
					t.Fatalf("%s = %q", n, got)
				}
				if c := linkCountOf(t, filepath.Join(dest, n)); c != 1 {
					t.Fatalf("%s has %d names", n, c)
				}
			}
			if res.Unlinked != 2 || res.HardLinks != 0 || res.Files != 3 {
				t.Fatalf("result %+v", res)
			}
			if runtime.GOOS != "windows" {
				if m := mode(t, filepath.Join(dest, "data/two")); m != 0o640 {
					t.Fatalf("mode %v, want the first name's 0640", m)
				}
			}
		})
	}
}

func errCross() error { return syscall.EXDEV }

// The first name is linked only if it is the file this restore put there.
// SABOTAGE: drop publishedFile's check and this fails.
func TestLinkSourceMustBeAFileThisRestorePublished(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lead"), []byte("planted"), 0o600)
	root := openTestRoot(t, dir)
	err := linkToLeader(root, "follower", "lead", nil, false, &RestoreResult{})
	if err == nil {
		t.Fatal("linked a file this restore did not publish")
	}
	if _, serr := os.Lstat(filepath.Join(dir, "follower")); serr == nil {
		t.Fatal("the new name exists")
	}
}

// If the first name is swapped for another file just before the link, the new
// name is removed and the restore stops.
func TestSwappedFirstNameStopsTheRestoreAndRemovesTheNewName(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	res := &RestoreResult{}
	if _, err := writeRestoredFile(root, "lead", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, false, res); err != nil {
		t.Fatal(err)
	}
	saved := rootLink
	t.Cleanup(func() { rootLink = saved })
	rootLink = func(r *os.Root, oldname, newname string) error {
		os.WriteFile(filepath.Join(dir, "swap"), []byte("evil"), 0o600)
		if err := os.Rename(filepath.Join(dir, "swap"), filepath.Join(dir, oldname)); err != nil {
			t.Fatal(err)
		}
		return saved(r, oldname, newname)
	}
	err := linkToLeader(root, "follower", "lead", nil, false, res)
	if err == nil || !strings.Contains(err.Error(), "changed while the restore ran") {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(dir, "follower")); serr == nil {
		t.Fatal("the new name was left")
	}
}

// Without -overwrite a file that appeared at a follower's name is never
// replaced.
func TestFollowerNeverReplacesWithoutOverwrite(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	res := &RestoreResult{}
	if _, err := writeRestoredFile(root, "lead", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, false, res); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "follower"), []byte("mine"), 0o600)
	if err := linkToLeader(root, "follower", "lead", nil, false, res); err == nil {
		t.Fatal("replaced a file")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "follower")); string(got) != "mine" {
		t.Fatalf("follower = %q", got)
	}
}

// Writing in place into a file with other names is still refused when one of
// them is not a name of the same backup file.
func TestInPlaceStillRefusesAStrangerName(t *testing.T) {
	dest := t.TempDir()
	b := hardBackup(false)
	if _, err := restoreInto(t, b, dest, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dest, "data/one"), filepath.Join(dest, "stranger")); err != nil {
		t.Skip("hard links not available")
	}
	if _, err := restoreInto(t, b, dest, true); err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Fatalf("err = %v", err)
	}
}

// AC7: a hard link in a Docker tar stream is recorded as one.
func TestTarHardLinkIsRecordedAsHardLink(t *testing.T) {
	stream := tarOf(t,
		&tar.Header{Name: "./a.db", Typeflag: tar.TypeReg, Size: 10, Mode: 0o644},
		&tar.Header{Name: "./b.db", Typeflag: tar.TypeLink, Linkname: "./a.db"},
	)
	rec := &metaRecorder{}
	if _, _, err := eachTarFile(stream, "volume/data/", rec, func(string, io.Reader, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range rec.entries {
		want := ""
		if e.Path == "volume/data/b.db" {
			want = "volume/data/a.db"
		}
		if e.Kind == kindFile && e.Hard != want {
			t.Fatalf("%s: h = %q, want %q", e.Path, e.Hard, want)
		}
		if e.Kind == kindFile {
			seen[e.Path] = true
		}
	}
	if !seen["volume/data/a.db"] || !seen["volume/data/b.db"] {
		t.Fatalf("both names must be recorded as files: %v", seen)
	}
}

// A name that is not UTF-8 survives in "h" like it does in "p".
func TestHardLinkNameKeepsNonUTF8Bytes(t *testing.T) {
	e := metaEntry{Path: "b", Kind: kindFile, Hard: "a\xff"}
	w := e.toWire()
	if w.Hard != "" || string(w.HardB) != "a\xff" {
		t.Fatalf("wire %+v", w)
	}
	if got := w.fromWire(); got.Hard != "a\xff" || got.HardB != nil {
		t.Fatalf("back %+v", got)
	}
}

// -overwrite onto names that were linked, when the backup has two different
// contents for them and the first is written in place: no name may end with
// contents other than its own index.
func TestOverwriteInPlaceNeverLeavesAFollowerWithTheLeadersContents(t *testing.T) {
	for _, withMode := range []bool{false, true} {
		dest := t.TempDir()
		if err := os.WriteFile(filepath.Join(dest, "a"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(dest, "a"), filepath.Join(dest, "b")); err != nil {
			t.Skip("hard links not available")
		}
		m := func(p, h string) metaEntry {
			e := metaEntry{Path: p, Kind: kindFile, Hard: h}
			if withMode {
				e.Mode = u32(0o600)
			}
			return e
		}
		b := metaBackup{files: map[string]string{"a": "first", "b": "second"}, meta: []metaEntry{m("a", ""), m("b", "a")}}
		cfg := newRestoreTest(t, b.server(t))
		cfg.Overwrite, cfg.IgnorePermissions = true, true
		if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
			t.Fatalf("withMode=%v: %v", withMode, err)
		}
		for n, want := range map[string]string{"a": "first", "b": "second"} {
			if got, _ := os.ReadFile(filepath.Join(dest, n)); string(got) != want {
				t.Fatalf("withMode=%v: %s = %q, want %q", withMode, n, got, want)
			}
		}
	}
}

// Identical empty files (an index with no chunks) link like any others.
func TestEmptyFollowersAreLinked(t *testing.T) {
	src := filepath.Join(t.TempDir(), "d")
	os.MkdirAll(src, 0o755)
	os.WriteFile(filepath.Join(src, "e1"), nil, 0o644)
	if err := os.Link(filepath.Join(src, "e1"), filepath.Join(src, "e2")); err != nil {
		t.Skip("hard links not available")
	}
	_, cfg := newLoop(t)
	cfg.Paths = []string{src}
	br, err := Backup(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	res, err := Restore(cfg, br.Timestamp, dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.HardLinks != 1 || !sameFileAt(t, filepath.Join(dest, "d/e1"), filepath.Join(dest, "d/e2")) {
		t.Fatalf("result %+v", res)
	}
}

// Two planned names that reach one directory entry through an alias folder
// are not counted twice: an unplanned name would otherwise go unnoticed.
func TestInPlaceCountsDirectoryEntriesNotPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links")
	}
	dir, outside := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(dir, "d"), 0o755)
	os.WriteFile(filepath.Join(dir, "lead"), []byte("x"), 0o600)
	if err := os.Link(filepath.Join(dir, "lead"), filepath.Join(dir, "d", "b")); err != nil {
		t.Skip("hard links not available")
	}
	if err := os.Link(filepath.Join(dir, "lead"), filepath.Join(outside, "stranger")); err != nil {
		t.Skip("hard links across these folders not available")
	}
	if err := os.Symlink("d", filepath.Join(dir, "alias")); err != nil {
		t.Skip(err)
	}
	root := openTestRoot(t, dir)
	fi, _ := root.Lstat("lead")
	res := &RestoreResult{groups: map[string][]string{"lead": {"d/b", "alias/b"}}}
	if res.othersAreFollowers(root, "lead", fi, 3) {
		t.Fatal("a name outside the folder was missed")
	}
	// Control: with a real second name instead of the alias, a full group passes.
	os.MkdirAll(filepath.Join(dir, "e"), 0o755)
	os.Link(filepath.Join(dir, "lead"), filepath.Join(dir, "e", "b"))
	res = &RestoreResult{groups: map[string][]string{"lead": {"d/b", "e/b", "f/none"}}}
	if res.othersAreFollowers(root, "lead", fi, 4) {
		t.Fatal("a missing name was accepted")
	}
	res = &RestoreResult{groups: map[string][]string{"lead": {"d/b", "e/b"}}}
	os.Remove(filepath.Join(outside, "stranger"))
	if !res.othersAreFollowers(root, "lead", fi, 3) {
		t.Fatal("a full group was refused")
	}
}

// A temporary link that cannot be removed is reported, not ignored.
func TestFailedTemporaryLinkRemovalIsReported(t *testing.T) {
	if runtime.GOOS == "windows" || isRoot() {
		t.Skip("needs a folder this user cannot write to after the link")
	}
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	res := &RestoreResult{}
	if _, err := writeRestoredFile(root, "lead", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, false, res); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "name"), []byte("old"), 0o600)
	before, _ := root.Lstat("name")
	saved := rootLink
	t.Cleanup(func() { rootLink = saved; os.Chmod(dir, 0o700) })
	rootLink = func(r *os.Root, oldname, newname string) error {
		if err := saved(r, oldname, newname); err != nil {
			return err
		}
		// Someone links the name to the first name meanwhile, and the folder
		// closes: the temporary name cannot be removed.
		os.Remove(filepath.Join(dir, "name"))
		os.Link(filepath.Join(dir, oldname), filepath.Join(dir, "name"))
		return os.Chmod(dir, 0o500)
	}
	if err := linkToLeader(root, "name", "lead", before, true, res); err != nil {
		t.Fatal(err)
	}
	if len(res.leftTemps) != 1 || !strings.Contains(res.leftTemps[0], ".ebs-restore-") {
		t.Fatalf("leftTemps = %v", res.leftTemps)
	}
}

// A long chain of names is resolved in one pass.
func TestLongHardLinkChainIsResolvedOnce(t *testing.T) {
	const n = 60000
	meta := make(map[string]metaEntry, n)
	p := &restorePlan{kinds: map[string]string{}}
	for i := 0; i < n; i++ {
		name := "f" + strconv.Itoa(i)
		e := metaEntry{Path: name, Kind: kindFile}
		if i > 0 {
			e.Hard = "f" + strconv.Itoa(i-1)
		}
		meta[name] = e
		p.kinds[name] = kindFile
	}
	start := time.Now()
	if err := p.planHardLinks(meta); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
	if p.leaderOf["f59999"] != "f0" || len(p.groups["f0"]) != n-1 {
		t.Fatal("chain not resolved to the first name")
	}
}

// Names a, b, c linked, backup holds three different contents with b and c
// marked as links of a: each name ends with its own contents.
func TestTwoDifferingFollowersOfAnExistingGroup(t *testing.T) {
	dest := t.TempDir()
	os.WriteFile(filepath.Join(dest, "a"), []byte("old"), 0o600)
	if err := os.Link(filepath.Join(dest, "a"), filepath.Join(dest, "b")); err != nil {
		t.Skip("hard links not available")
	}
	os.Link(filepath.Join(dest, "a"), filepath.Join(dest, "c"))
	k := func(p, h string) metaEntry { return metaEntry{Path: p, Kind: kindFile, Hard: h} }
	b := metaBackup{files: map[string]string{"a": "first", "b": "second", "c": "third"}, meta: []metaEntry{k("a", ""), k("b", "a"), k("c", "a")}}
	cfg := newRestoreTest(t, b.server(t))
	cfg.Overwrite, cfg.IgnorePermissions = true, true
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"a": "first", "b": "second", "c": "third"} {
		if got, _ := os.ReadFile(filepath.Join(dest, n)); string(got) != want {
			t.Fatalf("%s = %q, want %q", n, got, want)
		}
	}
}

// A first name this user cannot read still gets the follower check: the
// follower is not written with the leader's contents.
func TestUnreadableFirstNameStillChecksFollowers(t *testing.T) {
	if runtime.GOOS == "windows" || isRoot() {
		t.Skip("needs a file this user cannot read")
	}
	dest := t.TempDir()
	os.WriteFile(filepath.Join(dest, "a"), []byte("old"), 0o200)
	if err := os.Link(filepath.Join(dest, "a"), filepath.Join(dest, "b")); err != nil {
		t.Skip("hard links not available")
	}
	k := func(p, h string) metaEntry { return metaEntry{Path: p, Kind: kindFile, Hard: h} }
	b := metaBackup{files: map[string]string{"a": "first", "b": "second"}, meta: []metaEntry{k("a", ""), k("b", "a")}}
	cfg := newRestoreTest(t, b.server(t))
	cfg.Overwrite, cfg.IgnorePermissions = true, true
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(dest, "b"), 0o600)
	os.Chmod(filepath.Join(dest, "a"), 0o600)
	for n, want := range map[string]string{"a": "first", "b": "second"} {
		if got, _ := os.ReadFile(filepath.Join(dest, n)); string(got) != want {
			t.Fatalf("%s = %q, want %q", n, got, want)
		}
	}
}

// A first name put in place as a new file (because a linked name has other
// contents) is no more open than the file it replaces.
func TestReplacedFirstNameKeepsItsClosedMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	dest := t.TempDir()
	os.WriteFile(filepath.Join(dest, "a"), []byte("old"), 0o600)
	if err := os.Link(filepath.Join(dest, "a"), filepath.Join(dest, "b")); err != nil {
		t.Skip("hard links not available")
	}
	k := func(p, h string) metaEntry { return metaEntry{Path: p, Kind: kindFile, Hard: h} }
	b := metaBackup{files: map[string]string{"a": "first", "b": "second"}, meta: []metaEntry{k("a", ""), k("b", "a")}}
	cfg := newRestoreTest(t, b.server(t))
	cfg.Overwrite, cfg.IgnorePermissions = true, true
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, filepath.Join(dest, "a")); m&0o077 != 0 {
		t.Fatalf("a is now %v, more open than the 0600 file it replaced", m)
	}
}

// A grouped first name with one name and a mode that refuses reading is still
// written in place, so it keeps its mode.
func TestUnreadableSingleNameFirstNameStaysInPlace(t *testing.T) {
	if runtime.GOOS == "windows" || isRoot() {
		t.Skip("needs a file this user cannot read")
	}
	dest := t.TempDir()
	os.WriteFile(filepath.Join(dest, "a"), []byte("old"), 0o200)
	before, _ := os.Stat(filepath.Join(dest, "a"))
	k := func(p, h string) metaEntry { return metaEntry{Path: p, Kind: kindFile, Hard: h} }
	b := metaBackup{files: map[string]string{"a": "first", "b": "first"}, meta: []metaEntry{k("a", ""), k("b", "a")}}
	cfg := newRestoreTest(t, b.server(t))
	cfg.Overwrite, cfg.IgnorePermissions = true, true
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(filepath.Join(dest, "a"))
	if !os.SameFile(before, after) || after.Mode().Perm() != 0o200 {
		t.Fatalf("a was replaced or changed mode: %v", after.Mode())
	}
}

// A name linked to the first name after the restore started is not counted as
// part of the group, so the shared write is refused.
func TestNameLinkedAfterTheStartIsNotCounted(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lead"), []byte("x"), 0o600)
	if err := os.Link(filepath.Join(dir, "lead"), filepath.Join(dir, "late")); err != nil {
		t.Skip("hard links not available")
	}
	root := openTestRoot(t, dir)
	fi, _ := root.Lstat("lead")
	res := &RestoreResult{groups: map[string][]string{"lead": {"late"}}, before: map[string]os.FileInfo{}}
	if res.othersAreFollowers(root, "lead", fi, 2) {
		t.Fatal("a name that was not there at the start was counted")
	}
	late, _ := root.Lstat("late")
	res.before["late"] = late
	if !res.othersAreFollowers(root, "lead", fi, 2) {
		t.Fatal("a name that was there at the start was refused")
	}
}
