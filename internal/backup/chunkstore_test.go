package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func initStore(t *testing.T) *ChunkStore {
	t.Helper()
	cs := NewChunkStore(t.TempDir())
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return cs
}

func TestInit_CreatesRootAndBucketsLazily(t *testing.T) {
	cs := NewChunkStore(t.TempDir())
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// Init creates the chunk root but NOT the 65536 prefix buckets — those are
	// created on demand by the write path (ensureBucket). This keeps datastore
	// init cheap.
	info, err := os.Stat(cs.chunksPath)
	if err != nil || !info.IsDir() {
		t.Fatalf("chunk root not created: stat err=%v", err)
	}
	entries, err := os.ReadDir(cs.chunksPath)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 buckets right after Init, got %d", len(entries))
	}

	// Writing a chunk lazily creates exactly its prefix bucket.
	data := []byte("lazy bucket chunk")
	d := digest(data)
	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}
	bucket := filepath.Join(cs.chunksPath, d[:4])
	if info, err := os.Stat(bucket); err != nil || !info.IsDir() {
		t.Fatalf("bucket %s not created on write: stat err=%v", d[:4], err)
	}
	if !cs.HasChunk(d) {
		t.Fatal("HasChunk false after PutChunk into lazily-created bucket")
	}
}

func TestIsInitialized(t *testing.T) {
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if cs.IsInitialized() {
		t.Fatal("expected not initialized before Init()")
	}
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !cs.IsInitialized() {
		t.Fatal("expected initialized after Init()")
	}
}

func TestPutChunk_StoresAndVerifiesSHA256(t *testing.T) {
	cs := initStore(t)
	data := []byte("hello world")
	d := digest(data)

	dup, err := cs.PutChunk(d, data)
	if err != nil {
		t.Fatalf("PutChunk: %v", err)
	}
	if dup {
		t.Fatal("expected duplicate=false for new chunk")
	}
	if !cs.HasChunk(d) {
		t.Fatal("HasChunk returned false after PutChunk")
	}
}

func TestPutChunk_Duplicate(t *testing.T) {
	cs := initStore(t)
	data := []byte("dedup me")
	d := digest(data)

	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("first PutChunk: %v", err)
	}

	dup, err := cs.PutChunk(d, data)
	if err != nil {
		t.Fatalf("second PutChunk: %v", err)
	}
	if !dup {
		t.Fatal("expected duplicate=true for existing chunk")
	}
}

func TestPutChunk_WrongDigest(t *testing.T) {
	cs := initStore(t)
	data := []byte("real data")
	fakeDigest := strings.Repeat("ab", 32) // valid format but wrong hash

	_, err := cs.PutChunk(fakeDigest, data)
	if err == nil {
		t.Fatal("expected error for wrong digest")
	}
	if !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest mismatch error, got: %v", err)
	}
}

func TestGetChunk(t *testing.T) {
	cs := initStore(t)
	data := []byte("retrieve me")
	d := digest(data)

	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	got, err := cs.GetChunk(d)
	if err != nil {
		t.Fatalf("GetChunk: %v", err)
	}
	if string(got) != string(data) {
		t.Fatalf("got %q, want %q", got, data)
	}
}

func TestGetChunk_NotFound(t *testing.T) {
	cs := initStore(t)
	d := digest([]byte("nonexistent"))
	_, err := cs.GetChunk(d)
	if err == nil {
		t.Fatal("expected error for missing chunk")
	}
}

func TestGetChunkVerified_CorruptData(t *testing.T) {
	cs := initStore(t)
	data := []byte("original data")
	d := digest(data)

	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	// corrupt the chunk on disk — since data is stored compressed,
	// writing raw bytes will cause either a zstd decompress error
	// or a digest mismatch after decompression
	p, _ := cs.chunkPath(d)
	if err := os.WriteFile(p, []byte("corrupted"), 0644); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}

	_, err := cs.GetChunkVerified(d)
	if err == nil {
		t.Fatal("expected error for corrupt chunk")
	}
	errMsg := err.Error()
	if !strings.Contains(errMsg, "corrupt chunk") && !strings.Contains(errMsg, "zstd decompress") {
		t.Fatalf("expected corrupt/decompress error, got: %v", err)
	}
}

func TestGetChunkVerified_ValidData(t *testing.T) {
	cs := initStore(t)
	data := []byte("verified data")
	d := digest(data)

	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	got, err := cs.GetChunkVerified(d)
	if err != nil {
		t.Fatalf("GetChunkVerified: %v", err)
	}
	if string(got) != string(data) {
		t.Fatalf("got %q, want %q", got, data)
	}
}

func TestHasChunk(t *testing.T) {
	cs := initStore(t)
	data := []byte("check me")
	d := digest(data)

	if cs.HasChunk(d) {
		t.Fatal("HasChunk should be false before PutChunk")
	}
	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}
	if !cs.HasChunk(d) {
		t.Fatal("HasChunk should be true after PutChunk")
	}
}

func TestHasChunk_InvalidDigest(t *testing.T) {
	cs := initStore(t)
	if cs.HasChunk("not-a-valid-digest") {
		t.Fatal("HasChunk should return false for invalid digest")
	}
}

func TestDeleteChunk(t *testing.T) {
	cs := initStore(t)
	data := []byte("delete me")
	d := digest(data)

	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}
	if err := cs.DeleteChunk(d); err != nil {
		t.Fatalf("DeleteChunk: %v", err)
	}
	if cs.HasChunk(d) {
		t.Fatal("chunk still exists after DeleteChunk")
	}
}

func TestDeleteChunk_NotFound(t *testing.T) {
	cs := initStore(t)
	d := digest([]byte("ghost"))
	err := cs.DeleteChunk(d)
	if err == nil {
		t.Fatal("expected error deleting nonexistent chunk")
	}
}

func TestStats(t *testing.T) {
	cs := initStore(t)

	stats := cs.Stats()
	if stats.TotalChunks != 0 || stats.TotalBytes != 0 {
		t.Fatalf("empty store stats: chunks=%d bytes=%d", stats.TotalChunks, stats.TotalBytes)
	}

	chunks := [][]byte{
		[]byte("chunk one"),
		[]byte("chunk two"),
		[]byte("chunk three"),
	}
	for _, c := range chunks {
		d := digest(c)
		if _, err := cs.PutChunk(d, c); err != nil {
			t.Fatalf("PutChunk: %v", err)
		}
	}

	stats = cs.Stats()
	if stats.TotalChunks != 3 {
		t.Fatalf("expected 3 chunks, got %d", stats.TotalChunks)
	}
	// Chunks are stored compressed, so TotalBytes reflects compressed size on disk
	if stats.TotalBytes <= 0 {
		t.Fatalf("expected positive byte count, got %d", stats.TotalBytes)
	}
	if stats.TotalHuman == "" {
		t.Fatal("TotalHuman should not be empty")
	}
}

func TestListAllDigests(t *testing.T) {
	cs := initStore(t)

	digests, err := cs.ListAllDigests()
	if err != nil {
		t.Fatalf("ListAllDigests: %v", err)
	}
	if len(digests) != 0 {
		t.Fatalf("expected 0 digests, got %d", len(digests))
	}

	chunks := [][]byte{[]byte("a"), []byte("b"), []byte("c")}
	expected := make(map[string]bool)
	for _, c := range chunks {
		d := digest(c)
		expected[d] = true
		if _, err := cs.PutChunk(d, c); err != nil {
			t.Fatalf("PutChunk: %v", err)
		}
	}

	digests, err = cs.ListAllDigests()
	if err != nil {
		t.Fatalf("ListAllDigests: %v", err)
	}
	if len(digests) != len(expected) {
		t.Fatalf("expected %d digests, got %d", len(expected), len(digests))
	}
	for _, d := range digests {
		if !expected[d] {
			t.Errorf("unexpected digest: %s", d)
		}
	}
}

func TestCleanupTmpFiles(t *testing.T) {
	cs := initStore(t)

	// place some .tmp files in bucket dirs (buckets are created lazily, so make
	// them first)
	for _, bucket := range []string{"0000", "00ab", "ff00"} {
		dir := filepath.Join(cs.chunksPath, bucket)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("mkdir bucket: %v", err)
		}
		tmpFile := filepath.Join(dir, "deadbeef.tmp")
		if err := os.WriteFile(tmpFile, []byte("junk"), 0644); err != nil {
			t.Fatalf("write tmp: %v", err)
		}
	}

	cleaned := cs.CleanupTmpFiles()
	if cleaned != 3 {
		t.Fatalf("expected 3 cleaned, got %d", cleaned)
	}

	// verify they're gone
	for _, bucket := range []string{"0000", "00ab", "ff00"} {
		dir := filepath.Join(cs.chunksPath, bucket)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tmp") {
				t.Errorf("tmp file still exists: %s/%s", bucket, e.Name())
			}
		}
	}
}

func TestCleanupTmpFiles_IgnoresRealChunks(t *testing.T) {
	cs := initStore(t)
	data := []byte("real chunk")
	d := digest(data)
	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	// add a tmp file in the same bucket
	p, _ := cs.chunkPath(d)
	tmpFile := filepath.Join(filepath.Dir(p), "leftover.tmp")
	if err := os.WriteFile(tmpFile, []byte("junk"), 0644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}

	cleaned := cs.CleanupTmpFiles()
	if cleaned != 1 {
		t.Fatalf("expected 1 cleaned, got %d", cleaned)
	}
	if !cs.HasChunk(d) {
		t.Fatal("real chunk was deleted by cleanup")
	}
}

func TestNormalizeDigest(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"sha256:ABCDEF1234567890abcdef1234567890abcdef1234567890abcdef1234567890", "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"},
		{"ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890", "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"},
		{"sha256:  ABC  ", "abc"},
	}
	for _, tc := range tests {
		got := NormalizeDigest(tc.input)
		if got != tc.want {
			t.Errorf("NormalizeDigest(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestValidDigest(t *testing.T) {
	valid := strings.Repeat("ab", 32)
	if !validDigest(valid) {
		t.Errorf("expected %q to be valid", valid)
	}

	invalid := []string{
		"",
		"short",
		strings.Repeat("ab", 31),        // 62 chars
		strings.Repeat("ab", 33),        // 66 chars
		strings.Repeat("GG", 32),        // uppercase hex not allowed
		strings.Repeat("ab", 31) + "zz", // non-hex
	}
	for _, d := range invalid {
		if validDigest(d) {
			t.Errorf("expected %q to be invalid", d)
		}
	}
}

func TestConcurrentPutChunk(t *testing.T) {
	cs := initStore(t)
	data := []byte("concurrent write target")
	d := digest(data)

	var wg sync.WaitGroup
	errs := make(chan error, 20)

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := cs.PutChunk(d, data)
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent PutChunk error: %v", err)
	}

	if !cs.HasChunk(d) {
		t.Fatal("chunk missing after concurrent writes")
	}

	got, err := cs.GetChunkVerified(d)
	if err != nil {
		t.Fatalf("GetChunkVerified: %v", err)
	}
	if string(got) != string(data) {
		t.Fatal("data corrupted after concurrent writes")
	}
}

func TestFormatSize(t *testing.T) {
	tests := []struct {
		bytes uint64
		want  string
	}{
		{0, "0 B"},
		{100, "100.00 B"},
		{1024, "1.00 KB"},
		{1024 * 1024, "1.00 MB"},
		{1024 * 1024 * 1024, "1.00 GB"},
		{1024 * 1024 * 1024 * 1024, "1.00 TB"},
		{1536, "1.50 KB"},
	}
	for _, tc := range tests {
		got := FormatSize(tc.bytes)
		if got != tc.want {
			t.Errorf("FormatSize(%d) = %q, want %q", tc.bytes, got, tc.want)
		}
	}
}

func TestPutChunk_InvalidDigestFormat(t *testing.T) {
	cs := initStore(t)
	_, err := cs.PutChunk("not-valid", []byte("data"))
	if err == nil {
		t.Fatal("expected error for invalid digest format")
	}
}

func TestStats_IgnoresTmpFiles(t *testing.T) {
	cs := initStore(t)

	// store a real chunk
	data := []byte("real")
	d := digest(data)
	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	// create a .tmp file in the same bucket
	dir := filepath.Join(cs.chunksPath, d[:4])
	if err := os.WriteFile(filepath.Join(dir, "fake.tmp"), []byte("tmp junk"), 0644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}

	stats := cs.Stats()
	if stats.TotalChunks != 1 {
		t.Fatalf("expected 1 chunk (ignoring .tmp), got %d", stats.TotalChunks)
	}
}

func TestListAllDigests_IgnoresTmpAndInvalid(t *testing.T) {
	cs := initStore(t)

	data := []byte("legit")
	d := digest(data)
	if _, err := cs.PutChunk(d, data); err != nil {
		t.Fatalf("PutChunk: %v", err)
	}

	dir := filepath.Join(cs.chunksPath, d[:4])
	os.WriteFile(filepath.Join(dir, "fake.tmp"), []byte("junk"), 0644)
	os.WriteFile(filepath.Join(dir, "not-a-digest"), []byte("junk"), 0644)

	digests, err := cs.ListAllDigests()
	if err != nil {
		t.Fatalf("ListAllDigests: %v", err)
	}
	if len(digests) != 1 {
		t.Fatalf("expected 1 digest, got %d: %v", len(digests), digests)
	}
	if digests[0] != d {
		t.Fatalf("expected %s, got %s", d, digests[0])
	}
}

func TestPutChunk_DigestMismatchDoesNotStore(t *testing.T) {
	cs := initStore(t)
	data := []byte("real data")
	wrongDigest := digest([]byte("different data"))

	_, err := cs.PutChunk(wrongDigest, data)
	if err == nil {
		t.Fatal("expected error")
	}
	if cs.HasChunk(wrongDigest) {
		t.Fatal("mismatched chunk should not be stored")
	}
}

func TestMultipleChunks_DifferentBuckets(t *testing.T) {
	cs := initStore(t)

	var stored []string
	for i := 0; i < 10; i++ {
		data := []byte(fmt.Sprintf("chunk-%d-data", i))
		d := digest(data)
		stored = append(stored, d)
		dup, err := cs.PutChunk(d, data)
		if err != nil {
			t.Fatalf("PutChunk %d: %v", i, err)
		}
		if dup {
			t.Fatalf("chunk %d reported as duplicate on first write", i)
		}
	}

	for _, d := range stored {
		if !cs.HasChunk(d) {
			t.Errorf("missing chunk %s", d[:12])
		}
	}

	stats := cs.Stats()
	if stats.TotalChunks != 10 {
		t.Fatalf("expected 10 chunks, got %d", stats.TotalChunks)
	}
}
