package platform

import (
	"encoding/json"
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
