package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// memRestoreSource serves a restoreServer directly through RestoreSource
// without HTTP, optionally recording every GetFile / GetChunk call.
type memRestoreSource struct {
	srv         *restoreServer
	snapshots   []string
	mu          sync.Mutex
	chunkCalls  []string
	fileCalls   []string
	corruptDigs map[string][]byte
	missingDigs map[string]bool
}

func (m *memRestoreSource) ListSnapshots(_, _, _ string) ([]string, error) {
	if len(m.snapshots) > 0 {
		return append([]string(nil), m.snapshots...), nil
	}
	return []string{"2026-01-01T00:00:00Z"}, nil
}

func (m *memRestoreSource) GetManifest(_, _, _, _ string) (*chunkfmt.Manifest, error) {
	return m.srv.manifest, nil
}

func (m *memRestoreSource) GetFile(_, _, _, _, filename string) ([]byte, error) {
	m.mu.Lock()
	m.fileCalls = append(m.fileCalls, filename)
	m.mu.Unlock()
	if b, ok := m.srv.didx[filename]; ok {
		return b, nil
	}
	return nil, &fs.PathError{Op: "open", Path: filename, Err: fs.ErrNotExist}
}

func (m *memRestoreSource) GetChunk(_, digest string) ([]byte, error) {
	m.mu.Lock()
	m.chunkCalls = append(m.chunkCalls, digest)
	m.mu.Unlock()
	if m.missingDigs[digest] {
		return nil, &fs.PathError{Op: "open", Path: digest, Err: fs.ErrNotExist}
	}
	if bad, ok := m.corruptDigs[digest]; ok {
		return bad, nil
	}
	if b, ok := m.srv.chunks[digest]; ok {
		return b, nil
	}
	return nil, &fs.PathError{Op: "open", Path: digest, Err: fs.ErrNotExist}
}

func signedFixtureSource(t *testing.T, b metaBackup) (*memRestoreSource, []byte) {
	t.Helper()
	srv := b.server(t)
	key := signedManifest(t, srv.manifest)
	return &memRestoreSource{srv: srv}, key
}

func TestDryRunRestore_GoodBackup(t *testing.T) {
	src, key := signedFixtureSource(t, fixture)

	res, err := DryRunRestore(src, DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key,
	})
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res.Outcome != "all_came_back" {
		t.Fatalf("Outcome = %q, want %q (failed=%+v, metaProblems=%+v)", res.Outcome, "all_came_back", res.Failed, res.MetaProblems)
	}
	if res.FilesTotal != 3 || res.FilesChecked != 3 {
		t.Fatalf("FilesTotal=%d FilesChecked=%d, want 3/3", res.FilesTotal, res.FilesChecked)
	}
	wantBytes := int64(len("#!/bin/sh\n") + len("k") + len("elf"))
	if res.BytesChecked != wantBytes {
		t.Fatalf("BytesChecked = %d, want %d", res.BytesChecked, wantBytes)
	}
	if res.MetadataEntries != len(fixture.meta) {
		t.Fatalf("MetadataEntries = %d, want %d", res.MetadataEntries, len(fixture.meta))
	}
	if res.Sample {
		t.Fatal("Sample = true, want false")
	}
	if len(res.Failed) != 0 || len(res.MetaProblems) != 0 {
		t.Fatalf("unexpected problems: failed=%+v meta=%+v", res.Failed, res.MetaProblems)
	}
	const wantSummary = "contents rebuilt and matched; folder and permission list read and matched"
	if got := res.Summary(); got != wantSummary {
		t.Fatalf("Summary() = %q, want %q", got, wantSummary)
	}
	if strings.Contains(strings.ToLower(res.Summary()), "permissions restored") {
		t.Fatalf("Summary() must never say 'permissions restored': %q", res.Summary())
	}
}

func TestDryRunRestore_RefusesWithoutMasterKeyOrBadSignature(t *testing.T) {
	src, key := signedFixtureSource(t, fixture)

	// Missing master key must be refused.
	if _, err := DryRunRestore(src, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
	}); err == nil {
		t.Fatal("expected refusal when MasterKey is empty")
	}

	// Wrong master key must be refused.
	wrongKey := make([]byte, 32)
	copy(wrongKey, key)
	wrongKey[0] ^= 0xff
	if _, err := DryRunRestore(src, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  wrongKey,
	}); err == nil {
		t.Fatal("expected refusal when manifest signature does not match MasterKey")
	}

	// Unsigned manifest must be refused.
	unsignedSrc := &memRestoreSource{srv: fixture.server(t)}
	if _, err := DryRunRestore(unsignedSrc, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key,
	}); err == nil {
		t.Fatal("expected refusal for unsigned manifest")
	}
}

func TestDryRunRestore_RefusesDamagedMetadataList(t *testing.T) {
	// Case 1: metadata blob bytes tampered after manifest was signed.
	src, key := signedFixtureSource(t, fixture)
	src.srv.didx[metaPartName(0)] = []byte("corrupt-metadata-bytes")
	if _, err := DryRunRestore(src, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key,
	}); err == nil {
		t.Fatal("expected refusal when metadata blob does not match manifest checksum")
	}

	// Case 2: damaged zstd metadata even when manifest CSum matches the corrupt blob.
	srv := fixture.server(t)
	badBlob := []byte("not-valid-zstd-metadata")
	srv.didx[metaPartName(0)] = badBlob
	sum := sha256.Sum256(badBlob)
	for i, mf := range srv.manifest.Files {
		if mf.Filename == metaPartName(0) {
			srv.manifest.Files[i].CSum = hex.EncodeToString(sum[:])
		}
	}
	key2 := signedManifest(t, srv.manifest)
	if _, err := DryRunRestore(&memRestoreSource{srv: srv}, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key2,
	}); err == nil {
		t.Fatal("expected refusal when metadata blob cannot be decoded")
	}
}

func TestDryRunRestore_CorruptAndMissingChunksFailOnlyAffectedFile(t *testing.T) {
	// Corrupt one file's chunk -> only that file fails, the other two pass.
	src, key := signedFixtureSource(t, fixture)
	badDig := hexDigest(sha256.Sum256([]byte("k"))) // app/secret.key
	src.corruptDigs = map[string][]byte{badDig: []byte("X")}

	res, err := DryRunRestore(src, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key,
	})
	if err != nil {
		t.Fatalf("corrupt chunk should fail the file, not abort the whole run: %v", err)
	}
	if res.Outcome != "failed" {
		t.Fatalf("Outcome = %q, want failed", res.Outcome)
	}
	if res.FilesChecked != 3 {
		t.Fatalf("FilesChecked = %d, want 3 (must carry on after failure)", res.FilesChecked)
	}
	if len(res.Failed) != 1 || res.Failed[0].Path != "app/secret.key" {
		t.Fatalf("Failed = %+v, want single failure for app/secret.key", res.Failed)
	}
	if res.Failed[0].Reason != "contents do not match the backup's record" {
		t.Fatalf("Reason = %q, want %q", res.Failed[0].Reason, "contents do not match the backup's record")
	}

	// Missing one file's chunk -> only that file fails with "a piece is missing".
	src2, key2 := signedFixtureSource(t, fixture)
	src2.missingDigs = map[string]bool{badDig: true}
	res2, err := DryRunRestore(src2, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key2,
	})
	if err != nil {
		t.Fatalf("missing chunk should fail the file, not abort the whole run: %v", err)
	}
	if res2.Outcome != "failed" {
		t.Fatalf("Outcome = %q, want failed", res2.Outcome)
	}
	if res2.FilesChecked != 3 {
		t.Fatalf("FilesChecked = %d, want 3", res2.FilesChecked)
	}
	if len(res2.Failed) != 1 || res2.Failed[0].Path != "app/secret.key" {
		t.Fatalf("Failed = %+v, want single failure for app/secret.key", res2.Failed)
	}
	if res2.Failed[0].Reason != "a piece is missing" {
		t.Fatalf("Reason = %q, want %q", res2.Failed[0].Reason, "a piece is missing")
	}
}

func TestDryRunRestore_SizeMismatch(t *testing.T) {
	payload := []byte("hello world")
	dig := sha256.Sum256(payload)
	// Index claims 999 bytes, but the chunk is 11 bytes.
	didx, err := encodeDynamicIndex([]chunkfmt.DynamicEntry{{EndOffset: 999, Digest: dig}})
	if err != nil {
		t.Fatal(err)
	}
	didxSum := sha256.Sum256(didx)
	name := encodeIndexName("a/file.txt")
	parts, err := encodeMeta("linux", []metaEntry{
		{Path: "a", Kind: kindDir, Mode: u32(0o755)},
		{Path: "a/file.txt", Kind: kindFile, Mode: u32(0o644)},
	})
	if err != nil {
		t.Fatal(err)
	}
	metaSum := sha256.Sum256(parts[0])
	srv := &restoreServer{
		manifest: &chunkfmt.Manifest{
			PathFormat: chunkfmt.PathFormatEscaped,
			Files: []chunkfmt.ManifestFile{
				{Filename: name, Size: int64(len(didx)), CSum: hex.EncodeToString(didxSum[:])},
				{Filename: metaPartName(0), Size: int64(len(parts[0])), CSum: hex.EncodeToString(metaSum[:])},
			},
		},
		didx: map[string][]byte{
			name:            didx,
			metaPartName(0): parts[0],
		},
		chunks: map[string][]byte{hexDigest(dig): payload},
	}
	key := signedManifest(t, srv.manifest)

	res, err := DryRunRestore(&memRestoreSource{srv: srv}, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key,
	})
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res.Outcome != "failed" || len(res.Failed) != 1 || res.Failed[0].Reason != "size does not match" {
		t.Fatalf("got outcome=%q failed=%+v, want size does not match", res.Outcome, res.Failed)
	}
}

func TestDryRunRestore_MetaMismatchAndCaseFoldClash(t *testing.T) {
	// Metadata lists a file not in backup, and backup has a file missing from metadata.
	b := metaBackup{
		files: map[string]string{
			"dir/present.txt": "ok",
			"dir/unlisted.go": "ok2",
		},
		meta: []metaEntry{
			{Path: "dir", Kind: kindDir, Mode: u32(0o755)},
			{Path: "dir/present.txt", Kind: kindFile, Mode: u32(0o644)},
			{Path: "dir/ghost.txt", Kind: kindFile, Mode: u32(0o644)},
		},
	}
	src, key := signedFixtureSource(t, b)
	res, err := DryRunRestore(src, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key,
	})
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res.Outcome != "left_off" {
		t.Fatalf("Outcome = %q, want left_off", res.Outcome)
	}
	if len(res.MetaProblems) != 2 {
		t.Fatalf("MetaProblems = %v, want 2 entries", res.MetaProblems)
	}

	// Two names that differ only in case are ordinary on a file system that
	// tells them apart: a note, never a reason to call the backup incomplete.
	clash := metaBackup{
		files: map[string]string{
			"dir/Report.txt": "upper",
			"dir/report.txt": "lower",
		},
		meta: []metaEntry{
			{Path: "dir", Kind: kindDir, Mode: u32(0o755)},
			{Path: "dir/Report.txt", Kind: kindFile, Mode: u32(0o644)},
			{Path: "dir/report.txt", Kind: kindFile, Mode: u32(0o644)},
		},
	}
	src2, key2 := signedFixtureSource(t, clash)
	res2, err := DryRunRestore(src2, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key2,
	})
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res2.Outcome != "all_came_back" || len(res2.MetaProblems) != 0 || len(res2.Notes) != 1 {
		t.Fatalf("expected all_came_back with one case note, got outcome=%q metaProblems=%v notes=%v", res2.Outcome, res2.MetaProblems, res2.Notes)
	}
}

func TestDryRunRestore_DeterministicSamplingIncludesLargest(t *testing.T) {
	files := map[string]string{}
	meta := []metaEntry{{Path: "data", Kind: kindDir, Mode: u32(0o755)}}
	for i := 0; i < 10; i++ {
		rel := filepath.ToSlash(filepath.Join("data", "file_"+string(rune('a'+i))+".bin"))
		body := strings.Repeat(string(rune('0'+i)), 120)
		if i == 6 {
			body = strings.Repeat("L", 5000) // largest file
		}
		files[rel] = body
		meta = append(meta, metaEntry{Path: rel, Kind: kindFile, Mode: u32(0o644)})
	}
	b := metaBackup{files: files, meta: meta}
	srv := b.server(t)
	// Deliberately set Manifest.TotalSize tiny so we prove real index sizes drive sampling.
	srv.manifest.TotalSize = 10
	key := signedManifest(t, srv.manifest)

	largestDig := hexDigest(sha256.Sum256([]byte(files["data/file_g.bin"])))

	runOnce := func() (*DryRunResult, []string) {
		src := &memRestoreSource{srv: srv}
		res, err := DryRunRestore(src, DryRunOptions{
			Datastore:       "ds",
			BackupID:        "host1",
			BackupTime:      "2026-01-01T00:00:00Z",
			MasterKey:       key,
			SampleOverBytes: 2000,
			SampleFiles:     3,
		})
		if err != nil {
			t.Fatalf("DryRunRestore: %v", err)
		}
		return res, src.chunkCalls
	}

	res1, chunks1 := runOnce()
	res2, chunks2 := runOnce()

	if !res1.Sample || !res2.Sample {
		t.Fatalf("Sample = (%v, %v), want (true, true)", res1.Sample, res2.Sample)
	}
	if res1.FilesTotal != 10 || res1.FilesChecked != 3 || res2.FilesChecked != 3 {
		t.Fatalf("FilesTotal=%d FilesChecked=(%d,%d), want 10 and (3,3)", res1.FilesTotal, res1.FilesChecked, res2.FilesChecked)
	}
	if res1.Outcome != "all_came_back" {
		t.Fatalf("Outcome = %q, want all_came_back", res1.Outcome)
	}
	foundLargest := false
	for _, d := range chunks1 {
		if d == largestDig {
			foundLargest = true
			break
		}
	}
	if !foundLargest {
		t.Fatalf("largest file chunk %s was not sampled; got %v", largestDig, chunks1)
	}
	if !reflect.DeepEqual(chunks1, chunks2) {
		t.Fatalf("sampling was not deterministic: run1=%v run2=%v", chunks1, chunks2)
	}
}

func TestDryRunRestore_ReadBytesPerSecLimit(t *testing.T) {
	files := map[string]string{
		"a/one.bin":   strings.Repeat("a", 12000),
		"a/two.bin":   strings.Repeat("b", 12000),
		"a/three.bin": strings.Repeat("c", 12000),
	}
	meta := []metaEntry{
		{Path: "a", Kind: kindDir, Mode: u32(0o755)},
		{Path: "a/one.bin", Kind: kindFile, Mode: u32(0o644)},
		{Path: "a/two.bin", Kind: kindFile, Mode: u32(0o644)},
		{Path: "a/three.bin", Kind: kindFile, Mode: u32(0o644)},
	}
	src, key := signedFixtureSource(t, metaBackup{files: files, meta: meta})

	// 36,000 bytes at 120,000 B/s should take ~300ms.
	start := time.Now()
	res, err := DryRunRestore(src, DryRunOptions{
		Datastore:       "ds",
		BackupID:        "host1",
		BackupTime:      "2026-01-01T00:00:00Z",
		MasterKey:       key,
		ReadBytesPerSec: 120_000,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res.Outcome != "all_came_back" {
		t.Fatalf("Outcome = %q, want all_came_back", res.Outcome)
	}
	const wantMin = 240 * time.Millisecond
	if elapsed < wantMin {
		t.Fatalf("elapsed = %v, want at least %v for 36KB at 120KB/s", elapsed, wantMin)
	}
	if res.Duration < wantMin {
		t.Fatalf("res.Duration = %v, want at least %v", res.Duration, wantMin)
	}
}

func TestDryRunRestore_WritesNothingToDisk(t *testing.T) {
	src, key := signedFixtureSource(t, fixture)
	tmp := t.TempDir()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	snapDir := func(root string) map[string]string {
		out := map[string]string{}
		_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil || p == root {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			out[rel] = info.Mode().String() + ":" + info.ModTime().UTC().Format(time.RFC3339Nano) + ":" + strconv.FormatInt(info.Size(), 10)
			return nil
		})
		return out
	}

	beforeTmp := snapDir(tmp)
	beforeCwdEntries, _ := os.ReadDir(cwd)
	beforeCwd := make([]string, 0, len(beforeCwdEntries))
	for _, e := range beforeCwdEntries {
		beforeCwd = append(beforeCwd, e.Name())
	}
	sort.Strings(beforeCwd)

	res, err := DryRunRestore(src, DryRunOptions{
		Datastore:  "ds",
		BackupID:   "host1",
		BackupTime: "2026-01-01T00:00:00Z",
		MasterKey:  key,
	})
	if err != nil || res.Outcome != "all_came_back" {
		t.Fatalf("res=%+v err=%v", res, err)
	}

	afterTmp := snapDir(tmp)
	if !reflect.DeepEqual(beforeTmp, afterTmp) {
		t.Fatalf("temp dir changed: before=%v after=%v", beforeTmp, afterTmp)
	}
	afterCwdEntries, _ := os.ReadDir(cwd)
	afterCwd := make([]string, 0, len(afterCwdEntries))
	for _, e := range afterCwdEntries {
		afterCwd = append(afterCwd, e.Name())
	}
	sort.Strings(afterCwd)
	if !reflect.DeepEqual(beforeCwd, afterCwd) {
		t.Fatalf("working directory entries changed: before=%v after=%v", beforeCwd, afterCwd)
	}
}
