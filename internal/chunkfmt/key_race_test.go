package chunkfmt

import (
	"errors"
	"os"
	"sync"
	"testing"
)

// Many first-time callers at once all get the one key that ends up on disk;
// none is replaced by another.
func TestLoadOrCreateMasterKeyNeverReplacesAKey(t *testing.T) {
	dir := t.TempDir()
	keys := make([]MasterKey, 16)
	errs := make([]error, 16)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = LoadOrCreateMasterKey(dir)
		}(i)
	}
	wg.Wait()
	onDisk, err := LoadMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range keys {
		if errs[i] != nil || !EqualKeys(keys[i], onDisk) {
			t.Fatalf("caller %d got a key that is not the one on disk (err %v)", i, errs[i])
		}
	}
}

// Installing a recovery key over one made meanwhile is accepted only if it is
// the same key.
func TestInstallMasterKeyRefusesADifferentKey(t *testing.T) {
	dir := t.TempDir()
	mk, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallMasterKey(dir, mk); err != nil {
		t.Fatalf("same key refused: %v", err)
	}
	other, _ := GenerateMasterKey()
	if err := InstallMasterKey(dir, other); err != ErrKeyMismatch {
		t.Fatalf("different key: %v", err)
	}
}

// On a file system without hard links, keys are still created once, whole,
// and never replaced.
func TestKeyCreationWithoutHardLinks(t *testing.T) {
	saved := linkKeyFile
	linkKeyFile = func(string, string) error { return errors.New("operation not supported") }
	defer func() { linkKeyFile = saved }()
	TestLoadOrCreateMasterKeyNeverReplacesAKey(t)
	dir := t.TempDir()
	mk, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("%d files left; want only the key", len(entries))
	}
	got, err := LoadMasterKey(dir)
	if err != nil || !EqualKeys(got, mk) {
		t.Fatalf("key on disk differs: %v", err)
	}
}
