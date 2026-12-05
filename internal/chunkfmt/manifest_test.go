package chunkfmt

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWriteManifest_CreatesIndexJSON(t *testing.T) {
	dir := t.TempDir()
	m := &Manifest{
		BackupType: "vm",
		BackupID:   "100",
		BackupTime: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
		Files: []ManifestFile{
			{Filename: "disk0.fidx", Size: 1024, CSum: "abc123"},
		},
		ChunkCount: 5,
		TotalSize:  1024,
		CreatedAt:  time.Now().UTC(),
	}

	if err := WriteManifest(dir, m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}

	p := filepath.Join(dir, "index.json")
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("index.json not created: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("index.json is empty")
	}
}

func TestWriteManifest_NoTmpLeftover(t *testing.T) {
	dir := t.TempDir()
	m := &Manifest{BackupType: "vm", BackupID: "100"}
	if err := WriteManifest(dir, m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}

	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == "index.json.tmp" {
			t.Fatal("tmp file left behind after WriteManifest")
		}
	}
}

func TestReadManifest(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	bt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	original := &Manifest{
		BackupType: "ct",
		BackupID:   "200",
		BackupTime: bt,
		Files: []ManifestFile{
			{Filename: "rootfs.fidx", Size: 2048, CSum: "deadbeef"},
			{Filename: "config", Size: 128, CSum: "cafebabe"},
		},
		ChunkCount: 10,
		TotalSize:  2176,
		CreatedAt:  now,
	}

	if err := WriteManifest(dir, original); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}

	got, err := ReadManifest(dir)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}

	if got.BackupType != original.BackupType {
		t.Errorf("BackupType: got %q, want %q", got.BackupType, original.BackupType)
	}
	if got.BackupID != original.BackupID {
		t.Errorf("BackupID: got %q, want %q", got.BackupID, original.BackupID)
	}
	if !got.BackupTime.Equal(original.BackupTime) {
		t.Errorf("BackupTime: got %v, want %v", got.BackupTime, original.BackupTime)
	}
	if len(got.Files) != len(original.Files) {
		t.Fatalf("Files count: got %d, want %d", len(got.Files), len(original.Files))
	}
	for i, f := range got.Files {
		if f.Filename != original.Files[i].Filename {
			t.Errorf("File[%d].Filename: got %q, want %q", i, f.Filename, original.Files[i].Filename)
		}
		if f.Size != original.Files[i].Size {
			t.Errorf("File[%d].Size: got %d, want %d", i, f.Size, original.Files[i].Size)
		}
		if f.CSum != original.Files[i].CSum {
			t.Errorf("File[%d].CSum: got %q, want %q", i, f.CSum, original.Files[i].CSum)
		}
	}
	if got.ChunkCount != original.ChunkCount {
		t.Errorf("ChunkCount: got %d, want %d", got.ChunkCount, original.ChunkCount)
	}
	if got.TotalSize != original.TotalSize {
		t.Errorf("TotalSize: got %d, want %d", got.TotalSize, original.TotalSize)
	}
}

func TestReadManifest_Missing(t *testing.T) {
	dir := t.TempDir()
	_, err := ReadManifest(dir)
	if err == nil {
		t.Fatal("expected error for missing manifest")
	}
}

func TestBuildManifest_ScansDirectory(t *testing.T) {
	dir := t.TempDir()

	// create some files in the snap directory
	files := map[string]string{
		"disk0.fidx": "file-index-data-here",
		"config.cfg": "key=value",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	bt := time.Date(2026, 5, 1, 14, 30, 0, 0, time.UTC)
	m, err := BuildManifest(dir, "vm", "100", bt, 42)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}

	if m.BackupType != "vm" {
		t.Errorf("BackupType: got %q, want %q", m.BackupType, "vm")
	}
	if m.BackupID != "100" {
		t.Errorf("BackupID: got %q, want %q", m.BackupID, "100")
	}
	if !m.BackupTime.Equal(bt) {
		t.Errorf("BackupTime mismatch")
	}
	if m.ChunkCount != 42 {
		t.Errorf("ChunkCount: got %d, want 42", m.ChunkCount)
	}
	if len(m.Files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(m.Files))
	}

	found := make(map[string]bool)
	for _, f := range m.Files {
		found[f.Filename] = true
		if f.Size <= 0 {
			t.Errorf("file %s has zero/negative size", f.Filename)
		}
		if f.CSum == "" {
			t.Errorf("file %s has empty checksum", f.Filename)
		}
	}
	for name := range files {
		if !found[name] {
			t.Errorf("missing file in manifest: %s", name)
		}
	}

	if m.TotalSize <= 0 {
		t.Errorf("TotalSize should be positive, got %d", m.TotalSize)
	}
}

func TestBuildManifest_SkipsDirsAndIndexJSON(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "data.bin"), []byte("binary"), 0644)
	os.WriteFile(filepath.Join(dir, "index.json"), []byte("{}"), 0644)
	os.MkdirAll(filepath.Join(dir, "subdir"), 0755)

	m, err := BuildManifest(dir, "host", "node1", time.Now(), 0)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}

	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file (excluding index.json and subdirs), got %d", len(m.Files))
	}
	if m.Files[0].Filename != "data.bin" {
		t.Errorf("expected data.bin, got %s", m.Files[0].Filename)
	}
}

func TestBuildManifest_EmptyDir(t *testing.T) {
	dir := t.TempDir()
	m, err := BuildManifest(dir, "vm", "999", time.Now(), 0)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	if len(m.Files) != 0 {
		t.Fatalf("expected 0 files, got %d", len(m.Files))
	}
	if m.TotalSize != 0 {
		t.Errorf("expected TotalSize=0, got %d", m.TotalSize)
	}
}

func TestWriteReadManifest_Roundtrip(t *testing.T) {
	dir := t.TempDir()
	m := &Manifest{
		BackupType: "host",
		BackupID:   "node1",
		BackupTime: time.Date(2026, 1, 15, 8, 0, 0, 0, time.UTC),
		Files:      nil,
		ChunkCount: 0,
		TotalSize:  0,
		CreatedAt:  time.Date(2026, 1, 15, 8, 1, 0, 0, time.UTC),
	}
	if err := WriteManifest(dir, m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}
	got, err := ReadManifest(dir)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if got.BackupType != m.BackupType || got.BackupID != m.BackupID {
		t.Error("roundtrip mismatch")
	}
}

func TestWriteManifestNew_FallsBackWithoutHardLinks(t *testing.T) {
	orig := linkFile
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.ENOTSUP} }
	t.Cleanup(func() { linkFile = orig })

	dir := t.TempDir()
	m := &Manifest{BackupType: "vm", BackupID: "100"}
	if err := WriteManifestNew(dir, m); err != nil {
		t.Fatalf("write on a filesystem without hard links: %v", err)
	}
	if _, err := ReadManifest(dir); err != nil {
		t.Fatalf("manifest not published: %v", err)
	}
	if err := WriteManifestNew(dir, m); !errors.Is(err, ErrManifestExists) {
		t.Fatalf("want ErrManifestExists on the fallback path, got %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}
