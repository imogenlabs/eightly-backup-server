package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// metaBackup is a backup served by restoreServer: files by path and contents,
// plus the metadata a v0.2.0 agent would store beside them.
type metaBackup struct {
	files map[string]string
	meta  []metaEntry
	goos  string
}

func (b metaBackup) server(t *testing.T) *restoreServer {
	t.Helper()
	s := &restoreServer{manifest: &chunkfmt.Manifest{PathFormat: chunkfmt.PathFormatEscaped}, didx: map[string][]byte{}, chunks: map[string][]byte{}}
	for rel, body := range b.files {
		name := encodeIndexName(rel)
		didx, chunks := oneChunkDidx(t, []byte(body))
		s.didx[name] = didx
		for k, v := range chunks {
			s.chunks[k] = v
		}
		sum := sha256.Sum256(didx)
		s.manifest.Files = append(s.manifest.Files, chunkfmt.ManifestFile{Filename: name, CSum: hex.EncodeToString(sum[:])})
	}
	if b.meta != nil {
		goos := b.goos
		if goos == "" {
			goos = runtime.GOOS
		}
		parts, err := encodeMeta(goos, b.meta)
		if err != nil {
			t.Fatal(err)
		}
		for i, part := range parts {
			sum := sha256.Sum256(part)
			s.didx[metaPartName(i)] = part
			s.manifest.Files = append(s.manifest.Files, chunkfmt.ManifestFile{Filename: metaPartName(i), CSum: hex.EncodeToString(sum[:])})
		}
	}
	return s
}

func u32(v uint32) *uint32 { return &v }

var (
	oldTime = time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)
	fixture = metaBackup{
		files: map[string]string{"app/run.sh": "#!/bin/sh\n", "app/secret.key": "k", "app/bin/tool": "elf"},
		meta: []metaEntry{
			{Path: "app", Kind: kindDir, Mode: u32(0o750), MTime: oldTime.UnixNano()},
			{Path: "app/bin", Kind: kindDir, Mode: u32(0o755)},
			{Path: "app/empty", Kind: kindDir, Mode: u32(0o700)},
			{Path: "app/run.sh", Kind: kindFile, Mode: u32(0o755), MTime: oldTime.UnixNano()},
			{Path: "app/secret.key", Kind: kindFile, Mode: u32(0o600)},
			{Path: "app/bin/tool", Kind: kindFile, Mode: u32(0o4755)},
			{Path: "app/current", Kind: kindLink, Target: "run.sh", MTime: oldTime.UnixNano()},
			{Path: "app/zone", Kind: kindLink, Target: "/usr/share/zoneinfo/UTC"},
		},
	}
)

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

// AC1/AC2: folders (the empty one too), links, permissions and times come
// back. Without -keyfile the setuid bit is not applied.
func TestRestoreBringsBackFoldersLinksAndPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions and links")
	}
	cfg := newRestoreTest(t, fixture.server(t))
	dest := t.TempDir()
	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 3 || res.Links != 2 || !res.HasMetadata || res.Verified {
		t.Fatalf("result %+v", res)
	}
	app := filepath.Join(dest, "app")
	for p, want := range map[string]os.FileMode{
		"":           os.ModeDir | 0o750,
		"empty":      os.ModeDir | 0o700,
		"run.sh":     0o755,
		"secret.key": 0o600,
		"bin/tool":   0o755, // unverified: setuid dropped
	} {
		if got := mode(t, filepath.Join(app, p)); got != want {
			t.Errorf("%s: mode %v, want %v", p, got, want)
		}
	}
	if target, err := os.Readlink(filepath.Join(app, "zone")); err != nil || target != "/usr/share/zoneinfo/UTC" {
		t.Errorf("link zone -> %q %v", target, err)
	}
	if fi, _ := os.Stat(filepath.Join(app, "run.sh")); !fi.ModTime().Equal(oldTime) {
		t.Errorf("run.sh time %v, want %v", fi.ModTime(), oldTime)
	}
	if fi, _ := os.Stat(app); !fi.ModTime().Equal(oldTime) {
		t.Errorf("app time %v, want %v", fi.ModTime(), oldTime)
	}
	if fi, _ := os.Lstat(filepath.Join(app, "current")); !fi.ModTime().Equal(oldTime) {
		t.Errorf("link time %v, want %v", fi.ModTime(), oldTime)
	}
}

// With the datastore key the backup is verified; setuid comes back only when
// the owner can be set too, which takes root.
func TestRestoreWithKeyKeepsSetuidOnlyAsRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	s := fixture.server(t)
	key := signedManifest(t, s.manifest)
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = key
	dest := t.TempDir()
	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified {
		t.Fatal("a signed backup restored with its key must count as verified")
	}
	want := os.FileMode(0o755)
	if isRoot() {
		want |= os.ModeSetuid
	}
	if got := mode(t, filepath.Join(dest, "app/bin/tool")); got != want {
		t.Fatalf("tool: mode %v, want %v", got, want)
	}
}

// AC3: one file already there stops the restore before anything is written.
func TestRestoreRefusesToOverwriteAndWritesNothing(t *testing.T) {
	cfg := newRestoreTest(t, fixture.server(t))
	dest := t.TempDir()
	os.MkdirAll(filepath.Join(dest, "app"), 0o755)
	os.WriteFile(filepath.Join(dest, "app", "secret.key"), []byte("mine"), 0o600)
	_, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err == nil || !strings.Contains(err.Error(), "-overwrite") || !strings.Contains(err.Error(), "app/secret.key") {
		t.Fatalf("err = %v; want a refusal naming the file and -overwrite", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "app", "secret.key")); string(got) != "mine" {
		t.Fatal("the existing file was changed")
	}
	if left, _ := os.ReadDir(filepath.Join(dest, "app")); len(left) != 1 {
		t.Fatalf("the refused restore wrote %d item(s)", len(left)-1)
	}

	cfg.Overwrite = true
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "app", "secret.key")); string(got) != "k" {
		t.Fatalf("with -overwrite the file is %q, want the backup's", got)
	}
}

// AC5: a link planted in the restore folder, pointing outside it, cannot
// carry a write out, even under a folder that does not exist yet.
func TestRestoreNeverWritesThroughAPlantedLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlinks")
	}
	b := metaBackup{files: map[string]string{"evil/new/dir/payload": "owned"}}
	cfg := newRestoreTest(t, b.server(t))
	dest, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dest, "evil")); err != nil {
		t.Fatal(err)
	}
	for _, ow := range []bool{false, true} {
		cfg.Overwrite = ow
		if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err == nil {
			t.Fatalf("overwrite=%v: want a refusal", ow)
		}
		if left, _ := os.ReadDir(outside); len(left) != 0 {
			t.Fatalf("overwrite=%v: %d item(s) written outside the restore folder", ow, len(left))
		}
	}
}

// A restored link pointing outside is made as a link and never followed.
func TestRestoredLinksAreNeverFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlinks")
	}
	outside := t.TempDir()
	b := metaBackup{
		files: map[string]string{"a/file": "x"},
		meta:  []metaEntry{{Path: "a/out", Kind: kindLink, Target: outside}, {Path: "a/file", Kind: kindFile, Mode: u32(0o644)}},
	}
	cfg := newRestoreTest(t, b.server(t))
	dest := t.TempDir()
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	if mode(t, filepath.Join(dest, "a/out"))&os.ModeSymlink == 0 {
		t.Fatal("a/out is not a link")
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Fatal("something was written through the restored link")
	}
}

// A backup that puts a file under one of its own links is refused: the link
// would carry the write wherever it points.
func TestRestoreRefusesAFileUnderALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		// On Windows the restore makes no links at all (planRestore with
		// keepLinks false, and meta.go skips link entries), so there is no link
		// for a write to pass through and nothing to refuse.
		t.Skip("Unix symlinks")
	}
	b := metaBackup{
		files: map[string]string{"a/link/file": "x"},
		meta:  []metaEntry{{Path: "a/link", Kind: kindLink, Target: "/etc"}},
	}
	cfg := newRestoreTest(t, b.server(t))
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", t.TempDir(), nil); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("err = %v", err)
	}
}

// AC6: a folder where the backup has a file stops the restore, even with
// -overwrite; nothing is removed.
func TestRestoreNeverReplacesAFolder(t *testing.T) {
	cfg := newRestoreTest(t, fixture.server(t))
	cfg.Overwrite = true
	dest := t.TempDir()
	os.MkdirAll(filepath.Join(dest, "app", "run.sh", "inside"), 0o755)
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err == nil || !strings.Contains(err.Error(), "is a folder") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "app", "run.sh", "inside")); err != nil {
		t.Fatal("the folder was removed")
	}
}

// A folder that was already there keeps its own permissions.
func TestRestoreLeavesAnExistingFolderAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	cfg := newRestoreTest(t, fixture.server(t))
	dest := t.TempDir()
	os.Mkdir(filepath.Join(dest, "app"), 0o711)
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	if got := mode(t, filepath.Join(dest, "app")); got != os.ModeDir|0o711 {
		t.Fatalf("an existing folder became %v", got)
	}
}

// A metadata part that does not match the manifest stops the restore.
func TestRestoreRefusesTamperedMetadata(t *testing.T) {
	s := fixture.server(t)
	for i, mf := range s.manifest.Files {
		if _, ok := metaPartIndex(mf.Filename); ok {
			s.manifest.Files[i].CSum = strings.Repeat("0", 64)
		}
	}
	cfg := newRestoreTest(t, s)
	dest := t.TempDir()
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err == nil {
		t.Fatal("want a refusal")
	}
	if left, _ := os.ReadDir(dest); len(left) != 0 {
		t.Fatal("a refused restore wrote something")
	}
}

// A backup made before metadata was kept restores as before.
func TestRestoreOfAnOlderBackup(t *testing.T) {
	cfg := newRestoreTest(t, metaBackup{files: map[string]string{"etc/app/config": "c"}}.server(t))
	dest := t.TempDir()
	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil)
	if err != nil || res.Files != 1 || res.HasMetadata {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if runtime.GOOS != "windows" {
		if got, want := mode(t, filepath.Join(dest, "etc", "app")), refDirMode(t, filepath.Join(dest, "etc")); got != want {
			t.Fatalf("folder mode %v, want %v (what os.Mkdir 0755 gives here)", got, want)
		}
	}
}

// Metadata round-trips through encoding, and decoding refuses unsafe entries.
func TestMetaEncodingRoundTripAndLimits(t *testing.T) {
	uid := 1000
	in := []metaEntry{{Path: "a b/é", Kind: kindFile, Mode: u32(0o640), UID: &uid, GID: &uid, MTime: 5,
		Xattrs: map[string][]byte{"user.x": {0, 1, 2}}}}
	parts, err := encodeMeta("linux", in)
	if err != nil || len(parts) != 1 {
		t.Fatal(len(parts), err)
	}
	h, out, err := decodeMeta(strings.NewReader(string(parts[0])))
	if err != nil || h.OS != "linux" {
		t.Fatal(h, err)
	}
	got := out["a b/é"]
	if *got.Mode != 0o640 || *got.UID != 1000 || string(got.Xattrs["user.x"]) != "\x00\x01\x02" {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []metaEntry{
		{Path: "../x", Kind: kindFile},
		{Path: "/etc/passwd", Kind: kindFile},
		{Path: "a/../../b", Kind: kindDir},
		{Path: "l", Kind: kindLink},
		{Path: "m", Kind: kindFile, Mode: u32(0o17777)},
	} {
		parts, _ := encodeMeta("linux", []metaEntry{bad})
		h, out, err := decodeMeta(strings.NewReader(string(parts[0])))
		if bad.Kind == kindLink && runtime.GOOS == "windows" {
			// Windows restores no links, so a bad link is skipped and counted
			// (meta.go), not refused; it must still never reach the restore.
			if err != nil || len(out) != 0 || h.SkippedLinks != 1 {
				t.Errorf("%+v on Windows: err=%v entries=%d skipped=%d, want skipped", bad, err, len(out), h.SkippedLinks)
			}
			continue
		}
		if err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

// Owners, setuid/setgid, access lists and system attributes come only from a
// verified backup, and owners and setuid only as root.
func TestMetaPolicyTrustsOnlyAVerifiedBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows restores only times")
	}
	h := metaHeader{V: 1, OS: runtime.GOOS}
	un := newMetaPolicy(Config{}, false, h)
	if un.owner || un.special || un.acls || un.system || !un.perms || !un.xattrs {
		t.Fatalf("unverified policy %+v", un)
	}
	ve := newMetaPolicy(Config{}, true, h)
	if ve.owner != isRoot() || ve.special != isRoot() || ve.system != isRoot() || ve.acls != (runtime.GOOS == "linux" && isRoot()) {
		t.Fatalf("verified policy %+v (root=%v)", ve, isRoot())
	}
	other := newMetaPolicy(Config{}, true, metaHeader{V: 1, OS: "plan9"})
	if other.acls || other.xattrs || other.system {
		t.Fatalf("attributes from another system must not be applied: %+v", other)
	}
	ig := newMetaPolicy(Config{IgnoreACLs: true, IgnoreXattrs: true, IgnoreOwnership: true, IgnorePermissions: true}, true, h)
	if ig != (metaPolicy{}) {
		t.Fatalf("every -ignore flag set, but %+v", ig)
	}
}

// A verified restore checks every file's chunk list against the signed
// manifest: a server cannot swap the contents of a file whose permissions it
// cannot change.
func TestVerifiedRestoreRefusesASwappedIndex(t *testing.T) {
	s := fixture.server(t)
	key := signedManifest(t, s.manifest)
	evil, chunks := oneChunkDidx(t, []byte("attacker contents"))
	s.didx[encodeIndexName("app/bin/tool")] = evil
	for k, v := range chunks {
		s.chunks[k] = v
	}
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = key
	dest := t.TempDir()
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v; want a refusal", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "app", "bin", "tool")); err == nil {
		t.Fatal("the swapped file was written")
	}
}

// Folders whose permissions are not restored (a Windows backup, or
// -ignore-permissions) get 0755 less the umask, never stay private.
func TestFoldersWithoutKeptModesAreNotLeftPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	for _, c := range []struct {
		name string
		b    metaBackup
		cfg  func(*Config)
	}{
		{"windows backup", metaBackup{files: map[string]string{"w/a.txt": "a"}, goos: "windows",
			meta: []metaEntry{{Path: "w", Kind: kindDir, MTime: oldTime.UnixNano()}, {Path: "w/sub", Kind: kindDir}}}, func(*Config) {}},
		{"-ignore-permissions", fixture, func(c *Config) { c.IgnorePermissions = true }},
	} {
		cfg := newRestoreTest(t, c.b.server(t))
		c.cfg(&cfg)
		dest := t.TempDir()
		if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := refDirMode(t, dest)
		entries, _ := os.ReadDir(dest)
		top := filepath.Join(dest, entries[0].Name())
		if got := mode(t, top); got != want {
			t.Errorf("%s: folder %v, want %v", c.name, got, want)
		}
	}
}

// Two sources with the same folder name record it once, and an attribute
// over the per-item limit is left out, so the backup always restores.
func TestRecorderKeepsEachPathOnceAndCapsAttributes(t *testing.T) {
	r := &metaRecorder{}
	r.add(metaEntry{Path: "data", Kind: kindDir})
	r.add(metaEntry{Path: "data", Kind: kindDir})
	big := make([]byte, maxXattrsPerItem)
	r.add(metaEntry{Path: "data/f", Kind: kindFile, Xattrs: map[string][]byte{"user.a": []byte("small"), "user.z": big}})
	if len(r.entries) != 2 || r.dirs != 1 || r.droppedAttrs != 1 {
		t.Fatalf("entries=%d dirs=%d dropped=%d", len(r.entries), r.dirs, r.droppedAttrs)
	}
	parts, err := encodeMeta(runtime.GOOS, r.entries)
	if err != nil {
		t.Fatal(err)
	}
	if _, out, err := decodeMeta(strings.NewReader(string(parts[0]))); err != nil || string(out["data/f"].Xattrs["user.a"]) != "small" {
		t.Fatalf("decode: %v %v", out, err)
	}
}

// refDirMode is the mode os.Mkdir(0755) gives a new folder under parent, with
// this process's umask and the folder's default ACL.
func refDirMode(t *testing.T, parent string) os.FileMode {
	t.Helper()
	d := filepath.Join(parent, ".ref")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(d)
	return mode(t, d)
}

// posixACL builds a Linux access ACL value: owner rw, owning group as given,
// user 99 read, mask as given, others nothing.
func posixACL(group, mask uint16) []byte {
	b := []byte{2, 0, 0, 0}
	add := func(tag, perm uint16, id uint32) {
		b = append(b, byte(tag), byte(tag>>8), byte(perm), byte(perm>>8), byte(id), byte(id>>8), byte(id>>16), byte(id>>24))
	}
	add(0x01, 6, 0xffffffff)
	add(0x02, 4, 99)
	add(0x04, group, 0xffffffff)
	add(0x10, mask, 0xffffffff)
	add(0x20, 0, 0xffffffff)
	return b
}

// When an access list is left off, the group bits (the list's ceiling) are
// lowered to the list's own group entry: a file whose list kept its group out
// does not come back readable by that group.
func TestALeftOffAccessListNeverOpensTheGroup(t *testing.T) {
	e := metaEntry{Mode: u32(0o640), Xattrs: map[string][]byte{"system.posix_acl_access": posixACL(0, 4)}}
	pol := metaPolicy{perms: true}
	if got := fileMode(e, pol, false); got != 0o600 {
		t.Fatalf("mode %v, want 0600 (the ACL's group entry is ---)", got)
	}
	e.Xattrs["system.posix_acl_access"] = posixACL(6, 4)
	if got := fileMode(e, pol, false); got != 0o640 {
		t.Fatalf("mode %v, want 0640 (group rw limited by mask r)", got)
	}
	if got := fileMode(e, pol, true); got != 0o640 {
		t.Fatalf("with the ACL applied the mode is the backup's, got %v", got)
	}
	e.Xattrs["system.posix_acl_access"] = []byte("garbage")
	if got := fileMode(e, pol, false); got != 0o600 {
		t.Fatalf("an unreadable ACL must close the group bits, got %v", got)
	}
}

// Two sources that put different things at one path stop the backup; two
// sources sharing a folder do not.
func TestRecorderRefusesConflictingKinds(t *testing.T) {
	r := &metaRecorder{}
	r.add(metaEntry{Path: "data", Kind: kindDir})
	r.add(metaEntry{Path: "data", Kind: kindDir})
	if r.conflict != nil {
		t.Fatalf("a shared folder is not a conflict: %v", r.conflict)
	}
	r.add(metaEntry{Path: "data/x", Kind: kindDir})
	r.add(metaEntry{Path: "data/x", Kind: kindFile})
	if r.conflict == nil || !strings.Contains(r.conflict.Error(), "data/x") {
		t.Fatalf("conflict = %v", r.conflict)
	}
}

// A name and a link target that are not UTF-8 come back byte for byte.
func TestMetaKeepsNonUTF8NamesExactly(t *testing.T) {
	in := []metaEntry{{Path: "a\xff\xfe", Kind: kindLink, Target: "../t\x80rget"}}
	parts, err := encodeMeta("linux", in)
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := decodeMeta(strings.NewReader(string(parts[0])))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := out[in[0].Path]
	if !ok || got.Target != in[0].Target {
		t.Fatalf("got %q -> %q", got.Path, got.Target)
	}
}

// Metadata over the limits is refused when written and when read, never cut
// short quietly.
func TestMetaLimitsAreEnforcedBothWays(t *testing.T) {
	big := metaEntry{Path: "f", Kind: kindFile, Xattrs: map[string][]byte{"user.x": make([]byte, maxMetaLine)}}
	if _, err := encodeMeta("linux", []metaEntry{big}); !errors.Is(err, errMetaTooLarge) {
		t.Fatalf("encode err = %v", err)
	}
	c := &capReader{r: strings.NewReader("abcdef"), left: 3}
	b, err := io.ReadAll(c)
	if !errors.Is(err, errMetaTooLarge) {
		t.Fatalf("read %q err %v; want errMetaTooLarge", b, err)
	}
	c = &capReader{r: strings.NewReader("abc"), left: 3}
	if b, err := io.ReadAll(c); err != nil || string(b) != "abc" {
		t.Fatalf("a stream ending exactly at the limit: %q %v", b, err)
	}
}

// On Windows links are skipped and left out of the plan, so a file already at
// a link's name does not stop the restore.
func TestWindowsLinksAreLeftOutOfThePlan(t *testing.T) {
	meta := map[string]metaEntry{"a/l": {Path: "a/l", Kind: kindLink, Target: "x"}}
	p, err := planRestore([]restoreFile{{rel: "a/f"}}, meta, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.kinds["a/l"]; ok || p.skippedLinks != 1 || len(p.links) != 0 {
		t.Fatalf("plan %+v", p)
	}
}

// With -overwrite, a second name that the file system treats as the first
// (here, a hard link standing in for a case-insensitive folder) is caught
// instead of replacing what this restore just wrote.
func TestOverwriteCatchesTwoNamesForOneFile(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	res := &RestoreResult{}
	if _, err := writeRestoredFile(root, "A", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, true, res); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "A"), filepath.Join(dir, "a")); err != nil {
		t.Skip("hard links not available, or this file system already folds case")
	}
	if _, err := writeRestoredFile(root, "a", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{}, true, res); !errors.Is(err, errSameName) {
		t.Fatalf("err = %v, want errSameName", err)
	}
}

// Access lists name users by number, so they are restored only together with
// owners: never without root, never with -ignore-ownership.
func TestAccessListsNeedOwners(t *testing.T) {
	h := metaHeader{V: metaVersion, OS: runtime.GOOS}
	if p := newMetaPolicy(Config{IgnoreOwnership: true}, true, h); p.acls {
		t.Fatal("access lists restored with -ignore-ownership")
	}
	if !isRoot() {
		if p := newMetaPolicy(Config{}, true, h); p.acls {
			t.Fatal("access lists restored without root")
		}
	}
}

// Two names already hard-linked to one file are both restored with
// -overwrite; only a second name that folds to the first is a clash.
func TestOverwriteAcceptsExistingHardLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix hard links")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
		t.Skip("hard links not available")
	}
	root := openTestRoot(t, dir)
	res := &RestoreResult{}
	one := []chunkfmt.DynamicEntry{{EndOffset: 3}}
	// With kept permissions each name gets a new file, put in place by
	// rename: neither name is a clash, and the link between them is broken
	// rather than written through.
	for _, n := range []string{"a", "b"} {
		me := &metaEntry{Path: n, Kind: kindFile, Mode: u32(0o640)}
		if _, err := writeRestoredFile(root, n, one, abc, me, metaPolicy{perms: true}, true, res); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

// Writing into an existing file that has other names would change them too,
// possibly outside the restore folder: refused, and the file is left as it was.
func TestOverwriteInPlaceRefusesAFileWithOtherNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix hard links")
	}
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "shared"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(outside, "shared"), filepath.Join(dir, "f")); err != nil {
		t.Skip("hard links across these folders not available")
	}
	_, err := writeRestoredFile(openTestRoot(t, dir), "f", []chunkfmt.DynamicEntry{{EndOffset: 3}}, abc, nil, metaPolicy{perms: true}, true, &RestoreResult{})
	if err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "shared")); string(got) != "old" {
		t.Fatalf("the file outside changed: %q", got)
	}
}

// Two backup folders that a case-insensitive file system sees as one are
// refused instead of merged.
func TestTwoFoldersForOneNameAreRefused(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	if !caseInsensitive(root) {
		t.Skip("this file system tells case apart")
	}
	_, err := makeFolders(root, []string{"data", "data/A", "data/a"}, func(string) bool { return false }, &RestoreResult{})
	if !errors.Is(err, errSameName) {
		t.Fatalf("err = %v", err)
	}
}

// File capabilities, like owners, are put back only with owners.
func TestCapabilitiesNeedOwners(t *testing.T) {
	h := metaHeader{V: metaVersion, OS: runtime.GOOS}
	if p := newMetaPolicy(Config{IgnoreOwnership: true}, true, h); p.system {
		t.Fatal("capabilities restored with -ignore-ownership")
	}
}

// Names a case-insensitive file system treats as one fold to the same key,
// final sigma included.
func TestFoldNameMatchesFinalSigma(t *testing.T) {
	if foldName("ΟΔΟΣ") != foldName("οδος") || foldName("οδοσ") != foldName("οδος") {
		t.Fatal("Σ, σ and ς must fold together")
	}
	if foldName("Straße") != foldName("STRASSE") {
		t.Fatal("ß must fold to ss, as Linux casefold folders compare")
	}
	if foldName("I.txt") != foldName("ı.txt") {
		t.Fatal("I and dotless ı must fold together, as NTFS compares")
	}
}

// Two names in one folder that the destination folder treats as one are
// refused before anything is written; where the folder tells them apart,
// both are restored.
func TestCollisionsAreCheckedPerReceivingFolder(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	p, err := planRestore([]restoreFile{{rel: "d/A"}, {rel: "d/a"}}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	err = checkCollisions(root, p)
	if folderFoldsCase(root, ".") != (err != nil) {
		t.Fatalf("folds=%v err=%v", folderFoldsCase(root, "."), err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("the check left %d items behind", len(entries))
	}
}

// A backup records which volumes were read without their attributes, and a
// restore reads that back.
func TestMetaHeaderRecordsVolumesWithoutAttributes(t *testing.T) {
	parts, err := encodeMetaWith(metaHeader{OS: "linux", NoAttrs: []string{"volume/db"}}, []metaEntry{{Path: "volume/db", Kind: kindDir}})
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := decodeMeta(strings.NewReader(string(parts[0])))
	if err != nil || len(h.NoAttrs) != 1 || h.NoAttrs[0] != "volume/db" {
		t.Fatalf("h=%+v err=%v", h, err)
	}
}

// A folder that was already there keeps its own modification time, though
// files were added to it.
func TestExistingFolderKeepsItsTime(t *testing.T) {
	b := metaBackup{files: map[string]string{"app/new.txt": "new"}}
	cfg := newRestoreTest(t, b.server(t))
	dest := t.TempDir()
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Mkdir(filepath.Join(dest, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dest, "app"), old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dest, "app"))
	if err != nil || !fi.ModTime().Equal(old) {
		t.Fatalf("folder time %v, want %v (err %v)", fi.ModTime(), old, err)
	}
}
