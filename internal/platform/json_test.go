package platform

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicWriteJSON_WritesValidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	data := map[string]string{"key": "value", "foo": "bar"}
	if err := AtomicWriteJSON(path, data); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var result map[string]string
	if err := json.Unmarshal(content, &result); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if result["key"] != "value" {
		t.Fatalf("expected value, got %s", result["key"])
	}
	if result["foo"] != "bar" {
		t.Fatalf("expected bar, got %s", result["foo"])
	}
}

func TestAtomicWriteJSON_CreatesBackupFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	// Write initial file
	if err := AtomicWriteJSON(path, map[string]string{"v": "1"}); err != nil {
		t.Fatal(err)
	}

	// Write again — should create .bak
	if err := AtomicWriteJSON(path, map[string]string{"v": "2"}); err != nil {
		t.Fatal(err)
	}

	bakPath := path + ".bak"
	bakData, err := os.ReadFile(bakPath)
	if err != nil {
		t.Fatalf("expected backup file: %v", err)
	}

	var bak map[string]string
	if err := json.Unmarshal(bakData, &bak); err != nil {
		t.Fatal(err)
	}
	if bak["v"] != "1" {
		t.Fatalf("backup should contain old data, got v=%s", bak["v"])
	}

	// Current file should have new data
	curData, _ := os.ReadFile(path)
	var cur map[string]string
	json.Unmarshal(curData, &cur)
	if cur["v"] != "2" {
		t.Fatalf("current should have new data, got v=%s", cur["v"])
	}
}

func TestAtomicWriteJSON_NoBackupOnFirstWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	if err := AtomicWriteJSON(path, "hello"); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatal("no backup should exist on first write")
	}
}

func TestAtomicWriteJSON_NoPartialWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	// Write initial file
	if err := AtomicWriteJSON(path, map[string]int{"count": 42}); err != nil {
		t.Fatal(err)
	}

	// Verify no .tmp file remains
	tmpPath := path + ".tmp"
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatal("temp file should not exist after successful write")
	}

	// Verify the file is complete and parseable
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]int
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal("file should contain valid JSON")
	}
	if result["count"] != 42 {
		t.Fatalf("expected 42, got %d", result["count"])
	}
}

func TestAtomicWriteJSON_CorrectPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	if err := AtomicWriteJSON(path, "data"); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}
}

func TestAtomicWriteJSON_PrettyPrinted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	if err := AtomicWriteJSON(path, map[string]string{"a": "b"}); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(path)
	// MarshalIndent with 2-space indent should produce multi-line output
	if len(data) < 10 {
		t.Fatal("expected pretty-printed JSON, got compact")
	}
}

func TestAtomicWriteJSON_Array(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	items := []struct {
		Name string `json:"name"`
	}{
		{Name: "alpha"},
		{Name: "beta"},
	}
	if err := AtomicWriteJSON(path, items); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(path)
	var result []map[string]string
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if len(result) != 2 {
		t.Fatalf("expected 2 items, got %d", len(result))
	}
}

func TestAtomicWriteJSON_OverwritePreservesIntegrity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")

	// Write 10 times, each time verify integrity
	for i := 0; i < 10; i++ {
		data := map[string]int{"iteration": i}
		if err := AtomicWriteJSON(path, data); err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}

		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("iteration %d: read failed: %v", i, err)
		}
		var result map[string]int
		if err := json.Unmarshal(content, &result); err != nil {
			t.Fatalf("iteration %d: invalid JSON: %v", i, err)
		}
		if result["iteration"] != i {
			t.Fatalf("iteration %d: expected %d, got %d", i, i, result["iteration"])
		}
	}
}

func TestReadJSONWithRecovery_LivePathPreferred(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")

	if err := os.WriteFile(path, []byte(`{"v":"live"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte(`{"v":"bak"}`), 0600); err != nil {
		t.Fatal(err)
	}

	data, err := ReadJSONWithRecovery(path)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["v"] != "live" {
		t.Fatalf("live path must win over .bak, got %q", got["v"])
	}
}

// TestReadJSONWithRecovery_FromBackup is the core EBS-114 case: live path absent,
// good copy in .bak (the exact state a crash in the rename window leaves). The
// data must be recovered AND the .bak promoted back to the live path so the next
// save does not destroy the backup.
func TestReadJSONWithRecovery_FromBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")

	if err := os.WriteFile(path+".bak", []byte(`{"v":"recovered"}`), 0600); err != nil {
		t.Fatal(err)
	}

	data, err := ReadJSONWithRecovery(path)
	if err != nil {
		t.Fatalf("must recover from .bak, got error: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["v"] != "recovered" {
		t.Fatalf("expected recovered, got %q", got["v"])
	}
	// .bak was promoted to the live path.
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected live path restored from .bak, stat err=%v", err)
	}
}

// TestReadJSONWithRecovery_FromTmp covers a crash before .bak ever existed:
// only the freshly-written .tmp survives.
func TestReadJSONWithRecovery_FromTmp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")

	if err := os.WriteFile(path+".tmp", []byte(`{"v":"fromtmp"}`), 0600); err != nil {
		t.Fatal(err)
	}

	data, err := ReadJSONWithRecovery(path)
	if err != nil {
		t.Fatalf("must recover from .tmp, got error: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["v"] != "fromtmp" {
		t.Fatalf("expected fromtmp, got %q", got["v"])
	}
}

// TestReadJSONWithRecovery_CorruptLiveFallsBack: live path present but truncated
// garbage; the recovery must skip it and fall back to the valid .bak rather than
// failing or returning corrupt data.
func TestReadJSONWithRecovery_CorruptLiveFallsBack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")

	if err := os.WriteFile(path, []byte(`{"v":`), 0600); err != nil { // torn write
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte(`{"v":"good"}`), 0600); err != nil {
		t.Fatal(err)
	}

	data, err := ReadJSONWithRecovery(path)
	if err != nil {
		t.Fatalf("corrupt live must fall back to .bak, got error: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["v"] != "good" {
		t.Fatalf("expected good, got %q", got["v"])
	}
}

func TestReadJSONWithRecovery_NoStoreIsFirstRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")

	_, err := ReadJSONWithRecovery(path)
	if !errors.Is(err, ErrNoStore) {
		t.Fatalf("expected ErrNoStore for a fresh path, got %v", err)
	}
}

func TestReadJSONWithRecovery_AllCorruptFailsLoud(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")

	if err := os.WriteFile(path, []byte(`{bad`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte(`also bad`), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := ReadJSONWithRecovery(path)
	if err == nil {
		t.Fatal("all-corrupt store must fail loud, not return nil")
	}
	if errors.Is(err, ErrNoStore) {
		t.Fatal("corrupt-but-present store must NOT be reported as a first-run empty store")
	}
}
