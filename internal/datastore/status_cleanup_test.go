package datastore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

func TestStatusShowsTheLastGCAndCleanup(t *testing.T) {
	dir := t.TempDir()
	cs := bkp.NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := bkp.RunCleanup(dir, nil); err != nil {
		t.Fatal(err)
	}
	st, err := GetStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.GC.LastGCTime == nil || time.Since(*st.GC.LastGCTime) > time.Minute {
		t.Errorf("last_gc_time not reported: %+v", st.GC)
	}
	if st.GC.LastCleanup == nil {
		t.Error("last_cleanup not reported")
	}
}

func TestChunkStatsComeFromTheIndexWhenItHasThem(t *testing.T) {
	dir := t.TempDir()
	idx, err := bkp.OpenChunkIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Two rows with sizes and no files under .chunks: only the index can answer.
	d1 := strings.Repeat("a1", 32)
	d2 := strings.Repeat("b2", 32)
	idx.AddChunk(d1, 100)
	idx.AddChunk(d2, 250)
	os.MkdirAll(filepath.Join(dir, ".chunks"), 0o755)

	count, bytes := scanChunkStats(dir)
	if count != 2 || bytes != 350 {
		t.Errorf("got %d chunks, %d bytes; want 2, 350", count, bytes)
	}
}
