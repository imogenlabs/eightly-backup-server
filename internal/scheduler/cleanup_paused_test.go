package scheduler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// EBS-220: a cleanup that finds a backup gone deletes nothing and tells the
// owner once, not at every pass.
func TestAPausedCleanupAlertsOnce(t *testing.T) {
	s, store, alerts := newJobFixture(t, "main")
	if err := bkp.NewChunkStore(store.Path).Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bkp.CloseAllChunkIndexes() })
	for _, id := range []string{"app", "db"} {
		snap := filepath.Join(store.Path, "host", id, "2026-05-01T10:00:00Z")
		os.MkdirAll(snap, 0o755)
		os.WriteFile(filepath.Join(snap, "index.json"), []byte(`{"backup_type":"host","backup_id":"`+id+`","files":[]}`), 0o644)
	}
	s.runCleanup(store)
	if got := alerts(); len(got) != 0 {
		t.Fatalf("a clean pass alerted: %v", got)
	}

	if err := os.RemoveAll(filepath.Join(store.Path, "host", "db")); err != nil {
		t.Fatal(err)
	}
	s.runCleanup(store)
	s.runCleanup(store)
	got := alerts()
	if len(got) != 1 {
		t.Fatalf("want one alert for one pause, got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], "host/db") || !strings.Contains(got[0], "Nothing was deleted") {
		t.Errorf("the alert does not name the backup or say nothing was deleted: %s", got[0])
	}
	if _, ok := bkp.CleanSince(store.Path); ok {
		t.Error("a paused pass was taken for a clean one")
	}
}
