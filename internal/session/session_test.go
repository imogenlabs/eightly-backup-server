package session

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func testSessionManager(t *testing.T) (*SessionManager, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := ds.TestConfig("teststore", dir)
	mgr := ds.NewTestManager(cfg)
	sm := &SessionManager{
		sessions: make(map[string]*BackupSession),
		stores:   mgr,
		timeout:  6 * time.Hour,
	}
	return sm, dir
}

func TestSession_Create(t *testing.T) {
	sm, dir := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if s.ID == "" {
		t.Fatal("session ID is empty")
	}
	if s.Store != "teststore" {
		t.Errorf("Store: got %q, want %q", s.Store, "teststore")
	}
	if s.BackupType != "vm" {
		t.Errorf("BackupType: got %q, want %q", s.BackupType, "vm")
	}
	if s.BackupID != "100" {
		t.Errorf("BackupID: got %q, want %q", s.BackupID, "100")
	}
	if !s.BackupTime.Equal(bt) {
		t.Errorf("BackupTime mismatch")
	}
	if s.SnapDir == "" {
		t.Fatal("SnapDir is empty")
	}

	// snap dir should exist on disk
	if _, err := os.Stat(s.SnapDir); err != nil {
		t.Fatalf("snap dir not created: %v", err)
	}

	// chunk store should be initialized
	cs := bkp.NewChunkStore(dir)
	if !cs.IsInitialized() {
		t.Fatal("chunk store not initialized after session create")
	}
}

func TestSession_Create_AllValidTypes(t *testing.T) {
	for _, typ := range []string{"vm", "ct", "host"} {
		sm, _ := testSessionManager(t)
		bt := time.Now()
		s, err := sm.Create("teststore", typ, "1", bt)
		if err != nil {
			t.Fatalf("Create(%s): %v", typ, err)
		}
		if s.BackupType != typ {
			t.Errorf("type: got %q, want %q", s.BackupType, typ)
		}
	}
}

func TestSession_Create_InvalidType(t *testing.T) {
	sm, _ := testSessionManager(t)
	_, err := sm.Create("teststore", "invalid", "100", time.Now())
	if err == nil {
		t.Fatal("expected error for invalid backup type")
	}
}

func TestSession_Create_EmptyBackupID(t *testing.T) {
	sm, _ := testSessionManager(t)
	_, err := sm.Create("teststore", "vm", "", time.Now())
	if err == nil {
		t.Fatal("expected error for empty backup_id")
	}
}

func TestSession_Create_UnknownStore(t *testing.T) {
	sm, _ := testSessionManager(t)
	_, err := sm.Create("nonexistent", "vm", "100", time.Now())
	if err == nil {
		t.Fatal("expected error for unknown datastore")
	}
}

func TestSession_Get(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Now())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	got := sm.Get(s.ID)
	if got == nil {
		t.Fatal("Get returned nil for existing session")
	}
	if got.ID != s.ID {
		t.Errorf("ID mismatch: got %q, want %q", got.ID, s.ID)
	}
}

func TestSession_Get_TouchesLastAccess(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Now())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	s.mu.Lock()
	before := s.lastAccess
	s.mu.Unlock()

	time.Sleep(5 * time.Millisecond)
	sm.Get(s.ID)

	s.mu.Lock()
	after := s.lastAccess
	s.mu.Unlock()

	if !after.After(before) {
		t.Error("Get did not update lastAccess")
	}
}

func TestSession_Get_Unknown(t *testing.T) {
	sm, _ := testSessionManager(t)
	if sm.Get("nonexistent-id") != nil {
		t.Fatal("Get should return nil for unknown session")
	}
}

func TestSession_Finish(t *testing.T) {
	sm, _ := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// write a file into the snap dir so the manifest has something to record
	os.WriteFile(filepath.Join(s.SnapDir, "disk0.fidx"), []byte("index-data"), 0644)

	s.IncrChunks()
	s.IncrChunks()

	m, err := sm.Finish(s.ID)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	if m == nil {
		t.Fatal("Finish returned nil manifest")
	}
	if m.BackupType != "vm" {
		t.Errorf("manifest BackupType: got %q, want %q", m.BackupType, "vm")
	}
	if m.ChunkCount != 2 {
		t.Errorf("manifest ChunkCount: got %d, want 2", m.ChunkCount)
	}
	if len(m.Files) != 1 {
		t.Errorf("manifest Files: got %d, want 1", len(m.Files))
	}

	// manifest index.json should exist on disk
	if _, err := os.Stat(filepath.Join(s.SnapDir, "index.json")); err != nil {
		t.Fatalf("index.json not written: %v", err)
	}

	// session should be removed
	if sm.Get(s.ID) != nil {
		t.Fatal("session still exists after Finish")
	}
}

func TestSession_Finish_Unknown(t *testing.T) {
	sm, _ := testSessionManager(t)
	_, err := sm.Finish("nonexistent")
	if err == nil {
		t.Fatal("expected error for unknown session")
	}
}

func TestSession_Cancel(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, err := sm.Create("teststore", "vm", "100", time.Now())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	snapDir := s.SnapDir

	if err := sm.Cancel(s.ID); err != nil {
		t.Fatalf("Cancel: %v", err)
	}

	// snap dir should be removed
	if _, err := os.Stat(snapDir); !os.IsNotExist(err) {
		t.Fatal("snap dir still exists after Cancel")
	}

	// session should be removed
	if sm.Get(s.ID) != nil {
		t.Fatal("session still exists after Cancel")
	}
}

func TestSession_Cancel_Unknown(t *testing.T) {
	sm, _ := testSessionManager(t)
	err := sm.Cancel("nonexistent")
	if err == nil {
		t.Fatal("expected error for unknown session")
	}
}

func TestSession_ActiveCount(t *testing.T) {
	sm, _ := testSessionManager(t)

	if sm.ActiveCount() != 0 {
		t.Fatalf("expected 0 active, got %d", sm.ActiveCount())
	}

	s1, _ := sm.Create("teststore", "vm", "100", time.Now())
	s2, _ := sm.Create("teststore", "ct", "200", time.Now())
	if sm.ActiveCount() != 2 {
		t.Fatalf("expected 2 active, got %d", sm.ActiveCount())
	}

	sm.Cancel(s1.ID)
	if sm.ActiveCount() != 1 {
		t.Fatalf("expected 1 active after cancel, got %d", sm.ActiveCount())
	}

	sm.Finish(s2.ID)
	if sm.ActiveCount() != 0 {
		t.Fatalf("expected 0 active after finish, got %d", sm.ActiveCount())
	}
}

func TestSession_ChunkTracking(t *testing.T) {
	sm, _ := testSessionManager(t)
	s, _ := sm.Create("teststore", "vm", "100", time.Now())

	if s.ChunkCount() != 0 {
		t.Fatalf("expected 0 chunks initially, got %d", s.ChunkCount())
	}

	s.IncrChunks()
	s.IncrChunks()
	s.IncrChunks()

	if s.ChunkCount() != 3 {
		t.Fatalf("expected 3 chunks, got %d", s.ChunkCount())
	}
}

func TestSession_Create_SnapDirFormat(t *testing.T) {
	sm, dir := testSessionManager(t)
	bt := time.Date(2026, 5, 1, 14, 30, 0, 0, time.UTC)

	s, err := sm.Create("teststore", "vm", "100", bt)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	expected := filepath.Join(dir, "vm", "100", "2026-05-01T14:30:00Z")
	if s.SnapDir != expected {
		t.Errorf("SnapDir: got %q, want %q", s.SnapDir, expected)
	}
}
