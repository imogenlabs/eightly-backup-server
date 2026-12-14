package backup_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
	"github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

var _ agent.RestoreSource = (*backup.DryRunSource)(nil)

type diskBackupFixture struct {
	storeDir   string
	snapDir    string
	backupID   string
	backupTime string
	masterKey  chunkfmt.MasterKey
	cs         *backup.ChunkStore
	chunkDigs  map[string][]string // rel path -> chunk hex digests
	files      map[string][]byte
}

func encodeTestIndexName(rel string) string {
	r := strings.NewReplacer("%", "%25", "_", "%5F", "/", "__")
	return r.Replace(rel) + ".didx"
}

func encodeTestMetaBlob(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(zw)
	if err := enc.Encode(map[string]any{"v": 1, "os": "linux"}); err != nil {
		t.Fatal(err)
	}
	dirs := map[string]bool{}
	var rels []string
	for rel := range files {
		rels = append(rels, rel)
		for d := filepath.ToSlash(filepath.Dir(rel)); d != "." && d != ""; d = filepath.ToSlash(filepath.Dir(d)) {
			dirs[d] = true
		}
	}
	var dirList []string
	for d := range dirs {
		dirList = append(dirList, d)
	}
	sort.Strings(dirList)
	sort.Strings(rels)

	dirMode := uint32(0o755)
	fileMode := uint32(0o644)
	for _, d := range dirList {
		if err := enc.Encode(map[string]any{"p": d, "k": "d", "m": dirMode}); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range rels {
		if err := enc.Encode(map[string]any{"p": rel, "k": "f", "m": fileMode}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// buildDiskBackup creates a real encrypted, signed backup on disk with chunks,
// .didx indexes, an ebs-meta-0001.blob metadata list, and a signed index.json.
func buildDiskBackup(t *testing.T, files map[string][]byte) *diskBackupFixture {
	t.Helper()
	storeDir := t.TempDir()
	mk, err := chunkfmt.LoadOrCreateMasterKey(storeDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	cs := backup.NewChunkStore(storeDir)
	cs.SetEncryptionKey(mk.EncryptionKey())
	if err := cs.Init(); err != nil {
		t.Fatalf("cs.Init: %v", err)
	}

	const (
		backupType = "host"
		backupID   = "srv1"
		ts         = "2026-06-01T10:00:00Z"
	)
	snapDir := filepath.Join(storeDir, backupType, backupID, ts)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}

	chunkDigs := make(map[string][]string, len(files))
	var totalChunks int64
	for rel, content := range files {
		var entries []chunkfmt.DynamicEntry
		var end uint64
		// Split into 16 KiB chunks so larger files exercise multi-chunk reassembly.
		const chunkSize = 16 * 1024
		for off := 0; off < len(content); off += chunkSize {
			hi := off + chunkSize
			if hi > len(content) {
				hi = len(content)
			}
			part := content[off:hi]
			sum := sha256.Sum256(part)
			dig := hex.EncodeToString(sum[:])
			if _, err := cs.PutChunk(dig, part); err != nil {
				t.Fatalf("PutChunk %s: %v", rel, err)
			}
			end += uint64(len(part))
			entries = append(entries, chunkfmt.DynamicEntry{EndOffset: end, Digest: sum})
			chunkDigs[rel] = append(chunkDigs[rel], dig)
			totalChunks++
		}
		var didxBuf bytes.Buffer
		if err := chunkfmt.WriteDynamicIndex(&didxBuf, entries); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, encodeTestIndexName(rel)), didxBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	metaBlob := encodeTestMetaBlob(t, files)
	if err := os.WriteFile(filepath.Join(snapDir, "ebs-meta-0001.blob"), metaBlob, 0o600); err != nil {
		t.Fatal(err)
	}

	bt, _ := time.Parse(time.RFC3339, ts)
	m, err := chunkfmt.BuildManifest(snapDir, backupType, backupID, bt, totalChunks)
	if err != nil {
		t.Fatal(err)
	}
	m.Encrypted = true
	m.PathFormat = chunkfmt.PathFormatEscaped
	if err := chunkfmt.SignManifestStruct(m, mk.HMACKey()); err != nil {
		t.Fatal(err)
	}
	if err := chunkfmt.WriteManifestNew(snapDir, m); err != nil {
		t.Fatal(err)
	}

	return &diskBackupFixture{
		storeDir:   storeDir,
		snapDir:    snapDir,
		backupID:   backupID,
		backupTime: ts,
		masterKey:  mk,
		cs:         cs,
		chunkDigs:  chunkDigs,
		files:      files,
	}
}

func chunkDiskPath(storeDir, digest string) string {
	return filepath.Join(storeDir, ".chunks", digest[:4], digest)
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out[rel] = info.Mode().String() + "|" + strconv.FormatInt(info.Size(), 10) + "|" + info.ModTime().UTC().Format(time.RFC3339Nano)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

func TestDryRunSource_GoodBackupAndSummary(t *testing.T) {
	fix := buildDiskBackup(t, map[string][]byte{
		"etc/app.conf":      []byte("listen=8080\n"),
		"var/data/item.bin": bytes.Repeat([]byte("A"), 20_000),
		"var/data/empty":    {},
	})

	src := backup.NewDryRunSource(fix.storeDir)
	res, err := agent.DryRunRestore(src, agent.DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   fix.backupID,
		BackupTime: "", // test latest lookup via ListSnapshots too
		MasterKey:  fix.masterKey[:],
	})
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res.Outcome != agent.DryRunAllCameBack {
		t.Fatalf("Outcome = %q, want %q (failed=%+v meta=%+v)", res.Outcome, agent.DryRunAllCameBack, res.Failed, res.MetaProblems)
	}
	if res.FilesTotal != 3 || res.FilesChecked != 3 {
		t.Fatalf("FilesTotal=%d FilesChecked=%d, want 3/3", res.FilesTotal, res.FilesChecked)
	}
	wantBytes := int64(len("listen=8080\n") + 20_000)
	if res.BytesChecked != wantBytes {
		t.Fatalf("BytesChecked = %d, want %d", res.BytesChecked, wantBytes)
	}
	const wantSummary = "contents rebuilt and matched; folder and permission list read and matched"
	if got := res.Summary(); got != wantSummary {
		t.Fatalf("Summary() = %q, want %q", got, wantSummary)
	}
}

func TestDryRunSource_CorruptedChunkOnDisk(t *testing.T) {
	fix := buildDiskBackup(t, map[string][]byte{
		"docs/good.txt": []byte("intact document"),
		"docs/bad.txt":  []byte("file whose chunk will be corrupted"),
	})
	badPath := chunkDiskPath(fix.storeDir, fix.chunkDigs["docs/bad.txt"][0])
	if err := os.WriteFile(badPath, []byte("corrupted-ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := backup.NewDryRunSource(fix.storeDir)
	res, err := agent.DryRunRestore(src, agent.DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   fix.backupID,
		BackupTime: fix.backupTime,
		MasterKey:  fix.masterKey[:],
	})
	if err != nil {
		t.Fatalf("DryRunRestore returned fatal error, want per-file failure: %v", err)
	}
	if res.Outcome != agent.DryRunFailed {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, agent.DryRunFailed)
	}
	if res.FilesChecked != 2 {
		t.Fatalf("FilesChecked = %d, want 2", res.FilesChecked)
	}
	if len(res.Failed) != 1 || res.Failed[0].Path != "docs/bad.txt" {
		t.Fatalf("Failed = %+v, want only docs/bad.txt", res.Failed)
	}
	if res.BytesChecked != int64(len("intact document")) {
		t.Fatalf("BytesChecked = %d, want %d (intact file must pass)", res.BytesChecked, len("intact document"))
	}
}

func TestDryRunSource_DeletedChunkOnDisk(t *testing.T) {
	fix := buildDiskBackup(t, map[string][]byte{
		"docs/good.txt":    []byte("intact document"),
		"docs/missing.txt": []byte("file whose chunk will be deleted"),
	})
	delPath := chunkDiskPath(fix.storeDir, fix.chunkDigs["docs/missing.txt"][0])
	if err := os.Remove(delPath); err != nil {
		t.Fatal(err)
	}

	src := backup.NewDryRunSource(fix.storeDir)
	res, err := agent.DryRunRestore(src, agent.DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   fix.backupID,
		BackupTime: fix.backupTime,
		MasterKey:  fix.masterKey[:],
	})
	if err != nil {
		t.Fatalf("DryRunRestore returned fatal error, want per-file failure: %v", err)
	}
	if res.Outcome != agent.DryRunFailed {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, agent.DryRunFailed)
	}
	if len(res.Failed) != 1 || res.Failed[0].Path != "docs/missing.txt" {
		t.Fatalf("Failed = %+v, want only docs/missing.txt", res.Failed)
	}
	if res.Failed[0].Reason != "a piece is missing" {
		t.Fatalf("Reason = %q, want %q", res.Failed[0].Reason, "a piece is missing")
	}
	if res.BytesChecked != int64(len("intact document")) {
		t.Fatalf("BytesChecked = %d, want %d", res.BytesChecked, len("intact document"))
	}
}

func TestDryRunSource_BadManifestSignatureRefuses(t *testing.T) {
	fix := buildDiskBackup(t, map[string][]byte{
		"docs/a.txt": []byte("hello"),
	})
	m, err := chunkfmt.ReadManifest(fix.snapDir)
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = strings.Repeat("0", 64)
	if err := chunkfmt.WriteManifest(fix.snapDir, m); err != nil {
		t.Fatal(err)
	}

	src := backup.NewDryRunSource(fix.storeDir)
	if _, err := agent.DryRunRestore(src, agent.DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   fix.backupID,
		BackupTime: fix.backupTime,
		MasterKey:  fix.masterKey[:],
	}); err == nil {
		t.Fatal("expected refusal for wrong manifest signature")
	}
}

func TestDryRunSource_DamagedMetadataListRefuses(t *testing.T) {
	fix := buildDiskBackup(t, map[string][]byte{
		"docs/a.txt": []byte("hello"),
	})
	if err := os.WriteFile(filepath.Join(fix.snapDir, "ebs-meta-0001.blob"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := backup.NewDryRunSource(fix.storeDir)
	if _, err := agent.DryRunRestore(src, agent.DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   fix.backupID,
		BackupTime: fix.backupTime,
		MasterKey:  fix.masterKey[:],
	}); err == nil {
		t.Fatal("expected refusal for damaged metadata list on disk")
	}
}

type recordingSource struct {
	inner  agent.RestoreSource
	chunks []string
}

func (r *recordingSource) ListSnapshots(ds, typ, id string) ([]string, error) {
	return r.inner.ListSnapshots(ds, typ, id)
}
func (r *recordingSource) GetManifest(ds, typ, id, ts string) (*chunkfmt.Manifest, error) {
	return r.inner.GetManifest(ds, typ, id, ts)
}
func (r *recordingSource) GetFile(ds, typ, id, ts, fn string) ([]byte, error) {
	return r.inner.GetFile(ds, typ, id, ts, fn)
}
func (r *recordingSource) GetChunk(ds, dig string) ([]byte, error) {
	r.chunks = append(r.chunks, dig)
	return r.inner.GetChunk(ds, dig)
}

func TestDryRunSource_SamplingAndDeterminism(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 12; i++ {
		name := fmt.Sprintf("tree/file_%02d.bin", i)
		size := 500
		if i == 7 {
			size = 12_000 // largest file
		}
		files[name] = bytes.Repeat([]byte{byte('a' + i)}, size)
	}
	fix := buildDiskBackup(t, files)
	largestDig := fix.chunkDigs["tree/file_07.bin"][0]

	run := func() (*agent.DryRunResult, []string) {
		rec := &recordingSource{inner: backup.NewDryRunSource(fix.storeDir)}
		res, err := agent.DryRunRestore(rec, agent.DryRunOptions{
			Datastore:       "ds",
			BackupType:      "host",
			BackupID:        fix.backupID,
			BackupTime:      fix.backupTime,
			MasterKey:       fix.masterKey[:],
			SampleOverBytes: 4_000,
			SampleFiles:     4,
		})
		if err != nil {
			t.Fatalf("DryRunRestore: %v", err)
		}
		return res, rec.chunks
	}

	res1, chunks1 := run()
	res2, chunks2 := run()

	if !res1.Sample || !res2.Sample {
		t.Fatalf("Sample = (%v, %v), want (true, true)", res1.Sample, res2.Sample)
	}
	if res1.FilesTotal != 12 || res1.FilesChecked != 4 {
		t.Fatalf("FilesTotal=%d FilesChecked=%d, want 12/4", res1.FilesTotal, res1.FilesChecked)
	}
	if res1.Outcome != agent.DryRunAllCameBack {
		t.Fatalf("Outcome = %q, want %q", res1.Outcome, agent.DryRunAllCameBack)
	}
	hasLargest := false
	for _, d := range chunks1 {
		if d == largestDig {
			hasLargest = true
			break
		}
	}
	if !hasLargest {
		t.Fatalf("largest file was not included in sample: %v", chunks1)
	}
	if !reflect.DeepEqual(chunks1, chunks2) {
		t.Fatalf("sample differed between runs: %v vs %v", chunks1, chunks2)
	}
}

func TestDryRunSource_NothingWrittenToDisk(t *testing.T) {
	fix := buildDiskBackup(t, map[string][]byte{
		"a/one.txt": []byte("first file"),
		"b/two.txt": bytes.Repeat([]byte("Z"), 20_000),
	})
	watchedTmp := t.TempDir()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	beforeStore := snapshotTree(t, fix.storeDir)
	beforeTmp := snapshotTree(t, watchedTmp)
	beforeCwd, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatal(err)
	}
	beforeCwdNames := make([]string, len(beforeCwd))
	for i, e := range beforeCwd {
		beforeCwdNames[i] = e.Name()
	}

	src := backup.NewDryRunSource(fix.storeDir)
	res, err := agent.DryRunRestore(src, agent.DryRunOptions{
		Datastore:  "ds",
		BackupType: "host",
		BackupID:   fix.backupID,
		BackupTime: fix.backupTime,
		MasterKey:  fix.masterKey[:],
	})
	if err != nil || res.Outcome != agent.DryRunAllCameBack {
		t.Fatalf("res=%+v err=%v", res, err)
	}

	afterStore := snapshotTree(t, fix.storeDir)
	afterTmp := snapshotTree(t, watchedTmp)
	afterCwd, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatal(err)
	}
	afterCwdNames := make([]string, len(afterCwd))
	for i, e := range afterCwd {
		afterCwdNames[i] = e.Name()
	}

	if !reflect.DeepEqual(beforeStore, afterStore) {
		t.Fatalf("datastore tree changed during dry run:\nbefore=%v\nafter=%v", beforeStore, afterStore)
	}
	if !reflect.DeepEqual(beforeTmp, afterTmp) {
		t.Fatalf("watched temp dir changed:\nbefore=%v\nafter=%v", beforeTmp, afterTmp)
	}
	if !reflect.DeepEqual(beforeCwdNames, afterCwdNames) {
		t.Fatalf("working dir changed:\nbefore=%v\nafter=%v", beforeCwdNames, afterCwdNames)
	}
}

func TestDryRunSource_ReadRateLimit(t *testing.T) {
	fix := buildDiskBackup(t, map[string][]byte{
		"a/f1.bin": bytes.Repeat([]byte("1"), 16_000),
		"a/f2.bin": bytes.Repeat([]byte("2"), 16_000),
		"a/f3.bin": bytes.Repeat([]byte("3"), 16_000),
	})

	// 48,000 bytes at 160,000 B/s -> ~300ms expected.
	src := backup.NewDryRunSource(fix.storeDir)
	start := time.Now()
	res, err := agent.DryRunRestore(src, agent.DryRunOptions{
		Datastore:       "ds",
		BackupType:      "host",
		BackupID:        fix.backupID,
		BackupTime:      fix.backupTime,
		MasterKey:       fix.masterKey[:],
		ReadBytesPerSec: 160_000,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DryRunRestore: %v", err)
	}
	if res.Outcome != agent.DryRunAllCameBack {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, agent.DryRunAllCameBack)
	}
	const wantMin = 240 * time.Millisecond
	if elapsed < wantMin {
		t.Fatalf("elapsed = %v, want at least %v", elapsed, wantMin)
	}
}

func TestDryRunSource_RejectsUnsafePaths(t *testing.T) {
	dir := t.TempDir()
	src := backup.NewDryRunSource(dir)

	if _, err := src.ListSnapshots("ds", "../host", "srv1"); err == nil {
		t.Error("ListSnapshots accepted traversal backupType")
	}
	if _, err := src.GetManifest("ds", "host", "../srv1", "2026-01-01T00:00:00Z"); err == nil {
		t.Error("GetManifest accepted traversal backupID")
	}
	if _, err := src.GetFile("ds", "host", "srv1", "2026-01-01T00:00:00Z", "../secret"); err == nil {
		t.Error("GetFile accepted traversal filename")
	}
	if _, err := src.GetChunk("ds", "not-a-digest"); err == nil {
		t.Error("GetChunk accepted invalid digest")
	}
}
