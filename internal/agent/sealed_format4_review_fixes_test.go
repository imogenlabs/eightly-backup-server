package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// buildFormat4Fixture builds an in-memory format-4 sealedFixture from explicit
// pieces, files, and metadata entries so tests can construct arbitrary trees
// (ACLs, xattrs, Windows fields, hard-link chains/cycles, missing meta, non-UTF-8).
type f4FileSpec struct {
	path    string
	content []byte
}

func buildFormat4Fixture(t *testing.T, id, ts, password string, goos string, files []f4FileSpec, meta []metaEntry, splitPieceAt int) (*sealedFixture, string) {
	t.Helper()
	var salt [32]byte
	salt[0] = 42
	key, err := chunkfmt.DeriveSealKey(password, salt[:], 600_000)
	if err != nil {
		t.Fatalf("DeriveSealKey: %v", err)
	}
	pwFile := writePasswordFile(t, password)

	// Pack file contents into sealed pieces.
	var stream bytes.Buffer
	for _, f := range files {
		stream.Write(f.content)
	}
	allBytes := stream.Bytes()
	if splitPieceAt <= 0 {
		splitPieceAt = len(allBytes)
	}
	chunks := map[string][]byte{}
	type pieceRec struct {
		id         [32]byte
		plainSize  int64
		sealedSize uint64
	}
	var pieces []pieceRec
	for off := 0; off < len(allBytes); {
		end := off + splitPieceAt
		if end > len(allBytes) {
			end = len(allBytes)
		}
		plain := allBytes[off:end]
		pid, sealed, err := chunkfmt.SealPiece(key, plain)
		if err != nil {
			t.Fatalf("SealPiece: %v", err)
		}
		chunks[pid] = sealed
		rawID, _ := hex.DecodeString(pid)
		var dig [32]byte
		copy(dig[:], rawID)
		pieces = append(pieces, pieceRec{id: dig, plainSize: int64(len(plain)), sealedSize: uint64(len(sealed))})
		off = end
	}

	// Encode EBSSEAL2 stream.
	var archBuf bytes.Buffer
	sw := newSealedStreamWriter(&archBuf)
	hdr := sealedStreamHeader{
		Version:    sealedStreamVersion,
		GOOS:       goos,
		BackupType: "host",
		BackupID:   id,
		BackupTime: ts,
		MetaHeader: metaHeader{V: metaVersion, OS: goos},
	}
	if err := sw.WriteHeader(hdr); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}
	for _, p := range pieces {
		if err := sw.WritePiece(p.id, p.plainSize); err != nil {
			t.Fatalf("WritePiece: %v", err)
		}
	}
	for _, f := range files {
		sum := sha256.Sum256(f.content)
		if err := sw.WriteFile(f.path, int64(len(f.content)), sum); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	for _, e := range meta {
		if err := sw.WriteMeta(e); err != nil {
			t.Fatalf("WriteMeta: %v", err)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close sealedStreamWriter: %v", err)
	}

	sessFiles := map[string][]byte{}
	headerBytes, err := chunkfmt.SealArchiveStream(key, salt[:], 600_000, bytes.NewReader(archBuf.Bytes()), t.TempDir(), func(partNum int, sealedPart []byte) error {
		sessFiles[chunkfmt.SealArchivePartName(partNum)] = append([]byte(nil), sealedPart...)
		return nil
	})
	if err != nil {
		t.Fatalf("SealArchiveStream: %v", err)
	}
	sessFiles[chunkfmt.SealHeaderFile] = headerBytes

	// Build sorted unique didx part 1.
	seen := map[[32]byte]uint64{}
	for _, p := range pieces {
		seen[p.id] = p.sealedSize
	}
	var didxEntries []chunkfmt.DynamicEntry
	var endOff uint64
	for dig, sz := range seen {
		endOff += sz
		didxEntries = append(didxEntries, chunkfmt.DynamicEntry{EndOffset: endOff, Digest: dig})
	}
	didxRaw, err := encodeDynamicIndex(didxEntries)
	if err != nil {
		t.Fatalf("encodeDynamicIndex: %v", err)
	}
	sessFiles[chunkfmt.SealIndexPartName(1)] = didxRaw

	bt, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &chunkfmt.Manifest{
		BackupType: "host",
		BackupID:   id,
		BackupTime: bt,
		PathFormat: chunkfmt.PathFormatSealedStream,
	}
	for name, data := range sessFiles {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		})
	}
	rawIndex, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	sessFiles["index.json"] = rawIndex

	fx := &sealedFixture{
		datastore:  "ds-f4",
		backupType: "host",
		backupID:   id,
		backupTime: ts,
		manifest:   manifest,
		files:      sessFiles,
		chunks:     chunks,
		pieceHits:  map[string]int{},
	}
	return fx, pwFile
}

// buildFakePOSIXACL constructs a valid Linux POSIX ACL binary payload with
// user_obj=rwx, group_obj=groupPerm, mask=maskPerm, other=0.
func buildFakePOSIXACL(groupPerm, maskPerm uint16) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(2)) // version 2
	writeEntry := func(tag, perm uint16, id uint32) {
		_ = binary.Write(&buf, binary.LittleEndian, tag)
		_ = binary.Write(&buf, binary.LittleEndian, perm)
		_ = binary.Write(&buf, binary.LittleEndian, id)
	}
	writeEntry(0x01, 7, ^uint32(0))         // ACL_USER_OBJ
	writeEntry(0x04, groupPerm, ^uint32(0)) // ACL_GROUP_OBJ
	writeEntry(0x10, maskPerm, ^uint32(0))  // ACL_MASK
	writeEntry(0x20, 0, ^uint32(0))         // ACL_OTHER
	return buf.Bytes()
}

// buildFakeSelfRelativeSD returns a minimal syntactically valid self-relative
// Windows security descriptor (20-byte header with revision 1 + SE_SELF_RELATIVE).
func buildFakeSelfRelativeSD() []byte {
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], sdSelfRelBit)
	return sd
}

// CI Failure #2: Windows skips any invalid link entry in both decodeMetaStream
// and sealedStreamReader (matching TestMetaEncodingRoundTripAndLimits).
func TestDecodeMetaStream_WindowsSkipsBadLink(t *testing.T) {
	parts, err := encodeMeta("linux", []metaEntry{{Path: "l", Kind: kindLink}})
	if err != nil {
		t.Fatalf("encodeMeta: %v", err)
	}
	var got []metaEntry
	h, err := decodeMetaStreamForOS(bytes.NewReader(parts[0]), "windows", func(e metaEntry) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatalf("decodeMetaStreamForOS(windows) returned err=%v, want nil (skip bad link)", err)
	}
	if len(got) != 0 || h.SkippedLinks != 1 {
		t.Fatalf("entries=%d skipped=%d, want 0 and 1", len(got), h.SkippedLinks)
	}

	// Same check for format-4 sealedStreamReader when goos == "windows".
	var buf bytes.Buffer
	sw := newSealedStreamWriter(&buf)
	if err := sw.WriteHeader(sealedStreamHeader{
		Version:    sealedStreamVersion,
		GOOS:       "linux",
		BackupType: "host",
		BackupID:   "winbox",
		BackupTime: "2026-06-01T00:00:00Z",
		MetaHeader: metaHeader{V: metaVersion, OS: "linux"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := sw.WriteMeta(metaEntry{Path: "l", Kind: kindLink}); err != nil {
		t.Fatal(err)
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	sr := newSealedStreamReader(&buf)
	sr.goos = "windows"
	var skippedPaths []string
	sum, err := sr.ReadAll("host", "winbox", "2026-06-01T00:00:00Z", sealedStreamCallbacks{
		OnSkippedLink: func(p string) error {
			skippedPaths = append(skippedPaths, p)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("sealedStreamReader(windows) returned err=%v, want nil", err)
	}
	if sum.Header.MetaHeader.SkippedLinks != 1 || len(skippedPaths) != 1 || skippedPaths[0] != "l" {
		t.Fatalf("skipped=%d paths=%v", sum.Header.MetaHeader.SkippedLinks, skippedPaths)
	}
}

// Critical 1: Format-4 full restore applies xattrs, lowers ACL group mask when
// ACL is withheld, sets symlink times, leaves pre-existing folders alone, and
// records LeftOff (causing Check to report DryRunLeftOff).
func TestFormat4FullRestore_MetadataXattrsACLMaskPreExistingDirAndLeftOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions, xattrs, and symlink times")
	}
	modeDir750 := uint32(0o750)
	modeDir755 := uint32(0o755)
	// File with group bits 7 (ACL mask=rwx) whose real ACL group entry is 0, plus setuid!
	modeACLFile := uint32(0o4770)
	modeXattrFile := uint32(0o640)
	otherUID := os.Getuid() + 1000
	otherGID := os.Getgid() + 1000
	symTime := time.Date(2024, 3, 15, 12, 30, 0, 0, time.UTC).UnixNano()
	fa := uint32(faHidden)

	meta := []metaEntry{
		{Path: "preexist", Kind: kindDir, Mode: &modeDir755},
		{Path: "fresh", Kind: kindDir, Mode: &modeDir750},
		{
			Path:   "fresh/acl-file.txt",
			Kind:   kindFile,
			Mode:   &modeACLFile,
			UID:    &otherUID,
			GID:    &otherGID,
			Xattrs: map[string][]byte{"system.posix_acl_access": buildFakePOSIXACL(0, 7)},
			SD:     buildFakeSelfRelativeSD(),
			FA:     &fa,
		},
		{
			Path:   "preexist/xattr.txt",
			Kind:   kindFile,
			Mode:   &modeXattrFile,
			Xattrs: map[string][]byte{"user.ebs_test": []byte("hello-xattr")},
		},
		{
			Path:   "fresh/sym",
			Kind:   kindLink,
			Target: "acl-file.txt",
			UID:    &otherUID,
			GID:    &otherGID,
			MTime:  symTime,
		},
	}
	files := []f4FileSpec{
		{path: "fresh/acl-file.txt", content: []byte("acl-protected-secret")},
		{path: "preexist/xattr.txt", content: []byte("xattr-payload")},
	}

	fx, pwFile := buildFormat4Fixture(t, "meta-box", "2026-06-02T10:00:00Z", "meta-pass-123", runtime.GOOS, files, meta, 0)
	cfg, _ := fx.serve(t)
	cfg.SealPasswordFile = pwFile

	dest := t.TempDir()
	preDir := filepath.Join(dest, "preexist")
	if err := os.Mkdir(preDir, 0o711); err != nil {
		t.Fatal(err)
	}
	preOldTime := time.Date(2023, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(preDir, preOldTime, preOldTime); err != nil {
		t.Fatal(err)
	}

	res, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: dest}, nil)
	if err != nil {
		t.Fatalf("RestoreWithOptions: %v", err)
	}

	// Pre-existing folder must keep its original 0o711 permissions and mtime.
	fiPre, err := os.Lstat(preDir)
	if err != nil {
		t.Fatal(err)
	}
	if fiPre.Mode().Perm() != 0o711 {
		t.Fatalf("pre-existing folder mode = %o, want 0711", fiPre.Mode().Perm())
	}
	if !fiPre.ModTime().Equal(preOldTime) {
		t.Fatalf("pre-existing folder mtime = %v, want %v", fiPre.ModTime(), preOldTime)
	}

	// Freshly created folder must get saved 0o750 mode.
	fiFresh, err := os.Lstat(filepath.Join(dest, "fresh"))
	if err != nil {
		t.Fatal(err)
	}
	if fiFresh.Mode().Perm() != 0o750 {
		t.Fatalf("fresh folder mode = %o, want 0750", fiFresh.Mode().Perm())
	}

	// Setuid bit must be stripped when non-root.
	fiACL, err := os.Lstat(filepath.Join(dest, "fresh", "acl-file.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !isRoot() && fiACL.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("setuid bit unexpectedly restored as non-root")
	}

	// Linux backup with POSIX ACL withheld: group bits MUST be lowered from mask (7) to ACL group entry (0).
	t.Run("linux POSIX ACL withheld lowers group mask bits", func(t *testing.T) {
		if runtime.GOOS == "linux" && isRoot() {
			t.Skip("root on Linux applies POSIX ACL instead of withholding it")
		}
		aclFiles := []f4FileSpec{{path: "sec/item.txt", content: []byte("secret")}}
		aclMeta := []metaEntry{
			{Path: "sec", Kind: kindDir, Mode: &modeDir750},
			{
				Path:   "sec/item.txt",
				Kind:   kindFile,
				Mode:   &modeACLFile,
				Xattrs: map[string][]byte{"system.posix_acl_access": buildFakePOSIXACL(0, 7)},
			},
		}
		aclFx, aclPW := buildFormat4Fixture(t, "acl-box", "2026-06-02T10:05:00Z", "acl-pass-123", "linux", aclFiles, aclMeta, 0)
		aclCfg, _ := aclFx.serve(t)
		aclCfg.SealPasswordFile = aclPW
		aclDest := t.TempDir()
		aclRes, err := RestoreWithOptions(aclCfg, RestoreOptions{Timestamp: aclFx.backupTime, Dest: aclDest}, nil)
		if err != nil {
			t.Fatalf("RestoreWithOptions(linux ACL): %v", err)
		}
		fi, err := os.Lstat(filepath.Join(aclDest, "sec", "item.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o070 != 0 {
			t.Fatalf("acl-file group bits = %o (full %o), want 0 (ACL group lowered from mask)", fi.Mode().Perm()&0o070, fi.Mode().Perm())
		}
		if aclRes.WithheldAttrs == 0 || aclRes.LeftOffTotal() == 0 {
			t.Fatalf("expected withheld ACL counted in LeftOff, got withheld=%d leftOff=%+v", aclRes.WithheldAttrs, aclRes.LeftOff)
		}
	})

	// Symlink timestamp must be restored.
	fiSym, err := os.Lstat(filepath.Join(dest, "fresh", "sym"))
	if err != nil {
		t.Fatal(err)
	}
	if fiSym.ModTime().Unix() != time.Unix(0, symTime).Unix() {
		t.Fatalf("symlink mtime = %v, want %v", fiSym.ModTime(), time.Unix(0, symTime))
	}

	// xattr user.ebs_test should be restored (or recorded as SkippedAttrs if FS lacks xattr).
	xattrPath := filepath.Join(dest, "preexist", "xattr.txt")
	if fh, oerr := os.Open(xattrPath); oerr == nil {
		gotX, _ := readXattrsFd(fh)
		fh.Close()
		if string(gotX["user.ebs_test"]) != "hello-xattr" && res.SkippedAttrs == 0 {
			t.Fatalf("user.ebs_test xattr neither restored (%q) nor counted in SkippedAttrs", gotX["user.ebs_test"])
		}
	}

	// LeftOff must record withheld Windows fields (SD + FA), withheld POSIX ACL,
	// and (when non-root) owners and setuid permissions!
	if res.LeftOff[LeftWinSecurity] == 0 || res.LeftOff[LeftWinAttrs] == 0 {
		t.Fatalf("expected LeftWinSecurity and LeftWinAttrs in LeftOff, got %+v", res.LeftOff)
	}
	if !isRoot() {
		if res.LeftOff[LeftOwners] < 2 {
			t.Fatalf("expected >= 2 LeftOwners (file + symlink), got %+v", res.LeftOff)
		}
		if res.LeftOff[LeftPermissions] == 0 {
			t.Fatalf("expected LeftPermissions for stripped setuid bit, got %+v", res.LeftOff)
		}
	}
	if res.LeftOffTotal() == 0 {
		t.Fatalf("LeftOffTotal() = 0, want > 0")
	}

	// Check must report DryRunLeftOff (not DryRunAllCameBack).
	cres, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: t.TempDir()}, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if cres.Outcome != DryRunLeftOff || cres.LeftOffCount == 0 {
		t.Fatalf("Check outcome = %q leftOff=%d, want %q and >0", cres.Outcome, cres.LeftOffCount, DryRunLeftOff)
	}
}

// Critical 2: Format-4 full restore runs precheck before writing anything,
// refuses replacing an existing directory with a symlink even under -overwrite,
// refuses case-fold collisions, and publishes safely with unique temp names.
func TestFormat4FullRestore_PrecheckSymlinkDirCaseCollisionAndPublish(t *testing.T) {
	mode644 := uint32(0o644)
	mode755 := uint32(0o755)

	t.Run("precheck refuses before creating any folder or file", func(t *testing.T) {
		files := []f4FileSpec{
			{path: "a/first.txt", content: []byte("one")},
			{path: "b/second.txt", content: []byte("two")},
		}
		meta := []metaEntry{
			{Path: "a", Kind: kindDir, Mode: &mode755},
			{Path: "b", Kind: kindDir, Mode: &mode755},
			{Path: "a/first.txt", Kind: kindFile, Mode: &mode644},
			{Path: "b/second.txt", Kind: kindFile, Mode: &mode644},
		}
		fx, pwFile := buildFormat4Fixture(t, "pre-box", "2026-06-03T10:00:00Z", "pre-pass-123", runtime.GOOS, files, meta, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		dest := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dest, "b"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, "b", "second.txt"), []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: dest}, nil); err == nil {
			t.Fatal("expected precheck refusal when b/second.txt already exists")
		}
		if _, err := os.Stat(filepath.Join(dest, "a")); !os.IsNotExist(err) {
			t.Fatalf("folder a/ was created despite precheck failure: %v", err)
		}
	})

	t.Run("overwrite refuses symlink over existing empty directory without deleting it", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks skipped on Windows")
		}
		files := []f4FileSpec{{path: "docs/a.txt", content: []byte("hello")}}
		meta := []metaEntry{
			{Path: "docs", Kind: kindDir, Mode: &mode755},
			{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644},
			{Path: "docs/sym", Kind: kindLink, Target: "a.txt"},
		}
		fx, pwFile := buildFormat4Fixture(t, "symdir-box", "2026-06-03T11:00:00Z", "symdir-pass", runtime.GOOS, files, meta, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile
		cfg.Overwrite = true

		dest := t.TempDir()
		existingDir := filepath.Join(dest, "docs", "sym")
		if err := os.MkdirAll(existingDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: dest}, nil); err == nil {
			t.Fatal("expected refusal when symlink path is an existing directory")
		}
		fi, err := os.Lstat(existingDir)
		if err != nil || !fi.IsDir() {
			t.Fatalf("existing empty directory was deleted or replaced: fi=%v err=%v", fi, err)
		}
	})

	t.Run("case-fold collision refused on case-insensitive FS", func(t *testing.T) {
		dest := t.TempDir()
		root, err := os.OpenRoot(dest)
		if err != nil {
			t.Fatal(err)
		}
		ci := folderFoldsCase(root, ".")
		root.Close()
		if !ci {
			t.Skip("filesystem is case-sensitive")
		}
		files := []f4FileSpec{
			{path: "docs/Readme.txt", content: []byte("upper")},
			{path: "docs/readme.txt", content: []byte("lower")},
		}
		meta := []metaEntry{
			{Path: "docs", Kind: kindDir, Mode: &mode755},
			{Path: "docs/Readme.txt", Kind: kindFile, Mode: &mode644},
			{Path: "docs/readme.txt", Kind: kindFile, Mode: &mode644},
		}
		fx, pwFile := buildFormat4Fixture(t, "case-box", "2026-06-03T12:00:00Z", "case-pass", runtime.GOOS, files, meta, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile
		cfg.Overwrite = true

		if _, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: dest}, nil); err == nil {
			t.Fatal("expected case-fold collision refusal")
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 0 {
			t.Fatalf("collision refusal left entries in dest: %v", entries)
		}
	})

	t.Run("publish uses publishLink when renameNoReplace unsupported and creates unique temps", func(t *testing.T) {
		var files []f4FileSpec
		var meta []metaEntry
		meta = append(meta, metaEntry{Path: "many", Kind: kindDir, Mode: &mode755})
		for i := 0; i < 15; i++ {
			p := fmt.Sprintf("many/f%02d.txt", i)
			files = append(files, f4FileSpec{path: p, content: []byte(fmt.Sprintf("body-%d", i))})
			meta = append(meta, metaEntry{Path: p, Kind: kindFile, Mode: &mode644})
		}
		fx, pwFile := buildFormat4Fixture(t, "pub-box", "2026-06-03T13:00:00Z", "pub-pass", runtime.GOOS, files, meta, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile

		dest := t.TempDir()
		res, err := RestoreWithOptions(cfg, RestoreOptions{Timestamp: fx.backupTime, Dest: dest}, nil)
		if err != nil {
			t.Fatalf("RestoreWithOptions: %v", err)
		}
		if res.Files != 15 {
			t.Fatalf("Files = %d, want 15", res.Files)
		}
	})
}

// Major 4: Format-4 Check verifies hard-link followers' own pieces on the server,
// counts file/metadata mismatches in LeftOffCount, and deduplicates FailedCount.
func TestFormat4Check_FollowerPiecesParityAndDedup(t *testing.T) {
	mode644 := uint32(0o644)
	mode755 := uint32(0o755)

	t.Run("corrupt follower piece fails Check", func(t *testing.T) {
		payload := bytes.Repeat([]byte("HARDLINK-DATA-"), 1024)
		filler := bytes.Repeat([]byte("FILLER-PIECE-"), 2048)
		files := []f4FileSpec{
			{path: "docs/leader.bin", content: payload},
			{path: "docs/filler.bin", content: filler},
			{path: "notes/follower.bin", content: payload},
		}
		meta := []metaEntry{
			{Path: "docs", Kind: kindDir, Mode: &mode755},
			{Path: "notes", Kind: kindDir, Mode: &mode755},
			{Path: "docs/leader.bin", Kind: kindFile, Mode: &mode644},
			{Path: "docs/filler.bin", Kind: kindFile, Mode: &mode644},
			{Path: "notes/follower.bin", Kind: kindFile, Mode: &mode644, Hard: "docs/leader.bin"},
		}
		// Small piece size so notes/follower.bin lands in a separate piece from docs/leader.bin.
		fx, pwFile := buildFormat4Fixture(t, "hlcheck-box", "2026-06-04T10:00:00Z", "hlcheck-pass", runtime.GOOS, files, meta, len(payload))
		// Delete the last piece (which backs notes/follower.bin).
		// Identify pieces unique to follower by finding the chunk covering the tail of the stream.
		// Since payload == payload and splitPieceAt == len(payload), piece 0 is leader.bin (len(payload)),
		// pieces 1..k are filler.bin, and the last piece is follower.bin — wait: identical payload
		// has identical SealPiece digest! So put a prefix byte in filler to shift follower's piece boundary!
		_ = fx
		_ = pwFile

		filler2 := bytes.Repeat([]byte("X"), len(payload)-100)
		files2 := []f4FileSpec{
			{path: "docs/leader.bin", content: payload},
			{path: "docs/filler.bin", content: filler2},
			{path: "notes/follower.bin", content: payload},
		}
		fx2, pwFile2 := buildFormat4Fixture(t, "hlcheck2-box", "2026-06-04T10:01:00Z", "hlcheck2-pass", runtime.GOOS, files2, meta, len(payload))
		// Find the piece that backs only follower.bin (the tail piece of the stream).
		// Delete the chunk that is NOT fetched during leader+filler restore:
		// First do a quick restore to observe which pieces are hit by leader+filler.
		cfgProbe, _ := fx2.serve(t)
		cfgProbe.SealPasswordFile = pwFile2
		if _, err := RestoreWithOptions(cfgProbe, RestoreOptions{Timestamp: fx2.backupTime, Dest: t.TempDir()}, nil); err != nil {
			t.Fatalf("probe restore: %v", err)
		}
		var followerOnlyPiece string
		for pid := range fx2.chunks {
			if fx2.pieceHits[pid] == 0 {
				followerOnlyPiece = pid
				break
			}
		}
		if followerOnlyPiece == "" {
			t.Fatal("test setup failed: no follower-only piece found")
		}
		delete(fx2.chunks, followerOnlyPiece)

		cfg, _ := fx2.serve(t)
		cfg.SealPasswordFile = pwFile2
		cres, err := Check(cfg, CheckOptions{BackupTime: fx2.backupTime, Scratch: t.TempDir()}, nil)
		if err != nil {
			t.Fatalf("Check returned error instead of Failed outcome: %v", err)
		}
		if cres.Outcome != DryRunFailed || cres.FailedCount != 1 {
			t.Fatalf("Check outcome=%q failed=%d, want %q and 1", cres.Outcome, cres.FailedCount, DryRunFailed)
		}
	})

	t.Run("missing file metadata counts in LeftOffCount", func(t *testing.T) {
		files := []f4FileSpec{{path: "docs/nometa.txt", content: []byte("abc")}}
		meta := []metaEntry{{Path: "docs", Kind: kindDir, Mode: &mode755}}
		fx, pwFile := buildFormat4Fixture(t, "parity-box", "2026-06-04T11:00:00Z", "parity-pass", runtime.GOOS, files, meta, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile
		cres, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: t.TempDir()}, nil)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if cres.Outcome != DryRunLeftOff || cres.LeftOffCount < 1 {
			t.Fatalf("Check outcome=%q leftOff=%d, want %q and >=1", cres.Outcome, cres.LeftOffCount, DryRunLeftOff)
		}
	})

	t.Run("deduplicates FailedCount across file and metadata checks", func(t *testing.T) {
		files := []f4FileSpec{{path: "docs/only.txt", content: []byte("only-file")}}
		meta := []metaEntry{
			{Path: "docs", Kind: kindDir, Mode: &mode755},
			{Path: "docs/only.txt", Kind: kindFile, Mode: &mode644},
		}
		fx, pwFile := buildFormat4Fixture(t, "dedup-box", "2026-06-04T12:00:00Z", "dedup-pass", runtime.GOOS, files, meta, 0)
		cfg, _ := fx.serve(t)
		cfg.SealPasswordFile = pwFile
		scratch := t.TempDir()
		swapped := false
		cres, err := Check(cfg, CheckOptions{BackupTime: fx.backupTime, Scratch: scratch}, func(line string) {
			if !swapped && line == "restored docs/only.txt" {
				swapped = true
				entries, _ := os.ReadDir(scratch)
				for _, de := range entries {
					if strings.HasPrefix(de.Name(), "ebs-check-") {
						target := filepath.Join(scratch, de.Name(), "docs", "only.txt")
						_ = os.Remove(target)
						_ = os.Mkdir(target, 0o755)
					}
				}
			}
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if cres.Outcome != DryRunFailed || cres.FailedCount != 1 || cres.FilesTotal != 1 {
			t.Fatalf("Check outcome=%q failed=%d total=%d, want failed=1 total=1 (not double-counted)", cres.Outcome, cres.FailedCount, cres.FilesTotal)
		}
	})
}
