package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// From the release review: reading check history must never lose it. A damaged
// file is kept under a new name before an empty history replaces it.
func TestListChecksKeepsACopyOfADamagedFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, checksFile)
	damaged := []byte(`{"records": {"host/a/2026-01-01T00:00:00Z": [`)
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListAllChecks(root); err != nil {
		t.Fatalf("ListAllChecks: %v", err)
	}
	if !damagedCopyKept(t, root, damaged) {
		t.Fatal("a read lost the damaged check history")
	}
}

func damagedCopyKept(t *testing.T, root string, damaged []byte) bool {
	t.Helper()
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), checksFile+".damaged-") {
			if b, _ := os.ReadFile(filepath.Join(root, e.Name())); string(b) == string(damaged) {
				return true
			}
		}
	}
	return false
}

// From the release review: an unreadable file is an error, never an empty history.
func TestListChecksReportsAReadErrorAndKeepsTheFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, checksFile)
	if err := os.Mkdir(path, 0o700); err != nil { // reading a folder fails
		t.Fatal(err)
	}
	if _, err := ListAllChecks(root); err == nil {
		t.Fatal("ListAllChecks hid a read error")
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		t.Fatalf("a read replaced what was there: %v", err)
	}
}

// Recording a check over a damaged file keeps a copy of the damaged file.
func TestRecordCheckKeepsACopyOfADamagedFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, checksFile)
	damaged := []byte(`not json`)
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	h := makeReadinessSnapshot(t, root, "host", "laptop", "2026-04-10T12:00:00Z", 1, 10)
	if err := RecordCheck(root, CheckRecord{
		Datastore: "main", BackupType: "host", BackupID: "laptop", BackupTime: "2026-04-10T12:00:00Z",
		ManifestSHA256: h, Kind: CheckKindStorage, Reporter: "server", Outcome: CheckOutcomeAllCameBack,
	}); err != nil {
		t.Fatalf("RecordCheck: %v", err)
	}
	if !damagedCopyKept(t, root, damaged) {
		t.Fatal("the damaged check history was not kept")
	}
}
