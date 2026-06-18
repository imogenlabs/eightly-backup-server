// Package session manages in-progress backup upload sessions on the server.
// It lives outside internal/backup so that package stays free of the
// server-only datastore dependency (and thus stays portable for the agent).
package session

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

var validTypes = map[string]bool{"vm": true, "ct": true, "host": true}

type BackupSession struct {
	ID         string    `json:"id"`
	Store      string    `json:"store"`
	BackupType string    `json:"backup_type"`
	BackupID   string    `json:"backup_id"`
	BackupTime time.Time `json:"backup_time"`
	CreatedAt  time.Time `json:"created_at"`
	SnapDir    string    `json:"snap_dir"`

	mu         sync.Mutex
	lastAccess time.Time
	chunks     int64
	finished   bool
}

func (s *BackupSession) Touch() {
	s.mu.Lock()
	s.lastAccess = time.Now()
	s.mu.Unlock()
}

func (s *BackupSession) IncrChunks() {
	s.mu.Lock()
	s.chunks++
	s.mu.Unlock()
}

func (s *BackupSession) ChunkCount() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chunks
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*BackupSession
	stores   *ds.Manager
	timeout  time.Duration

	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
}

func NewSessionManager(stores *ds.Manager) *SessionManager {
	sm := &SessionManager{
		sessions: make(map[string]*BackupSession),
		stores:   stores,
		timeout:  6 * time.Hour,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	go sm.cleanup()
	return sm
}

// Close stops the background cleanup goroutine and blocks until it has exited.
// It is safe to call more than once. Every constructed SessionManager must be
// Closed (callers should defer it) so the cleanup goroutine does not leak.
func (sm *SessionManager) Close() {
	sm.stopOnce.Do(func() {
		close(sm.stop)
	})
	<-sm.done
}

func (sm *SessionManager) Create(storeName, backupType, backupID string, backupTime time.Time) (*BackupSession, error) {
	if !validTypes[backupType] {
		return nil, fmt.Errorf("invalid backup type: %s (must be vm, ct, or host)", backupType)
	}
	if backupID == "" {
		return nil, fmt.Errorf("backup_id is required")
	}

	cfg := sm.stores.Get(storeName)
	if cfg == nil {
		return nil, fmt.Errorf("datastore '%s' not found", storeName)
	}

	ts := backupTime.UTC().Format("2006-01-02T15:04:05Z")
	snapDir := filepath.Join(cfg.Path, backupType, backupID, ts)
	// Snapshot dirs hold manifests/backup contents; keep them owner-only
	// (SA-020 / EBS-91).
	if err := os.MkdirAll(snapDir, 0700); err != nil {
		return nil, fmt.Errorf("create snapshot dir: %w", err)
	}

	cs := bkp.NewChunkStore(cfg.Path)
	if !cs.IsInitialized() {
		if err := cs.Init(); err != nil {
			return nil, fmt.Errorf("init chunk store: %w", err)
		}
	}

	now := time.Now()
	session := &BackupSession{
		ID:         uuid.New().String(),
		Store:      storeName,
		BackupType: backupType,
		BackupID:   backupID,
		BackupTime: backupTime,
		CreatedAt:  now,
		SnapDir:    snapDir,
		lastAccess: now,
	}

	sm.mu.Lock()
	sm.sessions[session.ID] = session
	sm.mu.Unlock()

	log.Printf("[backup] session %s created: store=%s type=%s id=%s", session.ID[:8], storeName, backupType, backupID)
	return session, nil
}

func (sm *SessionManager) Get(sessionID string) *BackupSession {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	s := sm.sessions[sessionID]
	if s != nil {
		s.Touch()
	}
	return s
}

func (sm *SessionManager) Finish(sessionID string) (*chunkfmt.Manifest, error) {
	sm.mu.Lock()
	s := sm.sessions[sessionID]
	if s == nil {
		sm.mu.Unlock()
		return nil, fmt.Errorf("session not found")
	}
	delete(sm.sessions, sessionID)
	sm.mu.Unlock()

	s.mu.Lock()
	s.finished = true
	chunks := s.chunks
	s.mu.Unlock()

	m, err := chunkfmt.BuildManifest(s.SnapDir, s.BackupType, s.BackupID, s.BackupTime, chunks)
	if err != nil {
		return nil, fmt.Errorf("build manifest: %w", err)
	}

	// Chunks were stored encrypted at rest (SA-004); mark the manifest so verify
	// and restore know to decrypt, and sign it with the datastore's HMAC subkey
	// — a key independent of the chunk-encryption key (SA-006). The signature is
	// verified on every read/restore/verify and lets tampering be detected.
	cfg := sm.stores.Get(s.Store)
	if cfg == nil {
		return nil, fmt.Errorf("datastore '%s' not found", s.Store)
	}
	mk, err := chunkfmt.LoadOrCreateMasterKey(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("load datastore key: %w", err)
	}
	m.Encrypted = true
	hmacKey := mk.HMACKey()
	if err := chunkfmt.SignManifestStruct(m, hmacKey); err != nil {
		return nil, fmt.Errorf("sign manifest: %w", err)
	}

	if err := chunkfmt.WriteManifest(s.SnapDir, m); err != nil {
		return nil, fmt.Errorf("write manifest: %w", err)
	}

	log.Printf("[backup] session %s finished: %d chunks, %d files", sessionID[:8], chunks, len(m.Files))
	return m, nil
}

func (sm *SessionManager) Cancel(sessionID string) error {
	sm.mu.Lock()
	s := sm.sessions[sessionID]
	if s == nil {
		sm.mu.Unlock()
		return fmt.Errorf("session not found")
	}
	delete(sm.sessions, sessionID)
	sm.mu.Unlock()

	os.RemoveAll(s.SnapDir)
	log.Printf("[backup] session %s cancelled", sessionID[:8])
	return nil
}

func (sm *SessionManager) ActiveCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessions)
}

func (sm *SessionManager) cleanup() {
	defer close(sm.done)
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-sm.stop:
			return
		case now := <-ticker.C:
			sm.mu.Lock()
			for id, s := range sm.sessions {
				s.mu.Lock()
				idle := now.Sub(s.lastAccess)
				s.mu.Unlock()
				if idle > sm.timeout {
					delete(sm.sessions, id)
					os.RemoveAll(s.SnapDir)
					log.Printf("[backup] session %s expired (idle %s)", id[:8], idle.Round(time.Minute))
				}
			}
			sm.mu.Unlock()
		}
	}
}
