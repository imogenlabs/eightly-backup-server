// Package session manages in-progress backup upload sessions on the server.
// It lives outside internal/backup so that package stays free of the
// server-only datastore dependency (and thus stays portable for the agent).
package session

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

var validTypes = map[string]bool{"vm": true, "ct": true, "host": true}

// validBackupID constrains backup_id to a safe filesystem token: letters,
// digits, dot, underscore and hyphen only. This is intentionally stricter than
// "no separators" — it bans path separators and traversal sequences ("..", "/",
// "\\") and also drops control/space/glob characters that have no business in a
// backup group name (EBS-112). The leading-character ban on dot/hyphen stops
// "." / ".." and hidden/option-looking names.
var validBackupID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrTooManySessions is returned when the active-session cap is reached. The API
// layer maps it to HTTP 429 Too Many Requests (EBS-115).
var ErrTooManySessions = errors.New("too many active backup sessions")

// ErrSnapshotExists is returned when a session asks for a snapshot that is
// already finished, or that another live session is writing. The API layer maps
// it to HTTP 409 (EBS-202).
var ErrSnapshotExists = errors.New("a backup with this type, id and time already exists or is being uploaded")

// ErrFinishing is returned for an upload, a cancel or a second finish on a
// session whose manifest is being written. The API layer maps it to 409.
var ErrFinishing = errors.New("this backup is being finished")

// ErrSessionGone is returned for a session that is already being removed.
var ErrSessionGone = errors.New("session not found")

// ErrUploadsBusy is returned when Finish gives up waiting for an upload into
// the session (which is then open again), or when Cancel finds an upload still
// writing. The API layer maps it to 409.
var ErrUploadsBusy = errors.New("an upload into this backup is still running; try again shortly")

// finishWait bounds how long Finish waits for uploads already admitted.
var finishWait = 5 * time.Minute

// afterLookup runs in Finish right after it finds the session, before it
// claims it. Tests use it to race a Cancel into that moment.
var afterLookup func()

// beforeManifest runs in Finish after the session's uploads have drained and
// before its manifest is built. Tests set it to hold Finish in that window.
var beforeManifest func()

// DefaultMaxSessions caps concurrent in-flight upload sessions server-wide.
const DefaultMaxSessions = 50

// DefaultMaxSessionsPerUser caps concurrent in-flight sessions for one owner, so
// a single client cannot exhaust the global cap (EBS-115).
const DefaultMaxSessionsPerUser = 10

// validateBackupID rejects a backup_id that is empty or contains anything that
// could escape the datastore group directory (EBS-112).
func validateBackupID(backupID string) error {
	if backupID == "" {
		return fmt.Errorf("backup_id is required")
	}
	if !validBackupID.MatchString(backupID) {
		return fmt.Errorf("invalid backup_id %q: only letters, digits, '.', '_' and '-' are allowed (no path separators)", backupID)
	}
	if backupID == "." || backupID == ".." {
		return fmt.Errorf("invalid backup_id %q", backupID)
	}
	return nil
}

// ownerOrAnon renders an empty owner as "anon" for security log attribution.
func ownerOrAnon(owner string) string {
	if owner == "" {
		return "anon"
	}
	return owner
}

// confinedWithin reports whether child resolves to a path inside (or equal to)
// root, after cleaning. Both are compared with a trailing separator so that
// "/data/foo" is not considered inside "/data/foobar". This is the defence in
// depth backing the charset check on backup_id (EBS-112).
func confinedWithin(root, child string) bool {
	rootClean := filepath.Clean(root)
	childClean := filepath.Clean(child)
	if childClean == rootClean {
		return true
	}
	prefix := rootClean
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	return strings.HasPrefix(childClean, prefix)
}

type BackupSession struct {
	ID         string    `json:"id"`
	Store      string    `json:"store"`
	BackupType string    `json:"backup_type"`
	BackupID   string    `json:"backup_id"`
	BackupTime time.Time `json:"backup_time"`
	CreatedAt  time.Time `json:"created_at"`
	SnapDir    string    `json:"snap_dir"`
	// StorePath is the datastore folder as it was when the session began. The
	// change counter is keyed by it, not by name, because a datastore removed
	// and added again under the same name may live somewhere else (EBS-189).
	StorePath string `json:"-"`
	// Owner is the user ID that created the session, used for the per-user cap
	// (EBS-115). Empty for callers that do not attribute an owner.
	Owner string `json:"owner,omitempty"`
	// PathFormat is the index-name encoding the client declared at create; it is
	// copied onto the manifest (EBS-203). Set once, before the ID is returned.
	PathFormat int `json:"path_format,omitempty"`

	mu         sync.Mutex
	indexNames map[string]bool
	lastAccess time.Time
	chunks     int64
	// finishing is set when Finish starts. From then on no upload is admitted,
	// and the session stays in the manager's map, holding the snapshot against a
	// second session, GC and prune, until its manifest is written (EBS-209).
	finishing bool
	// writers counts uploads in progress, so Finish builds the manifest only
	// after the last one has landed; drained is closed when it drops to zero.
	// A plain count rather than a sync.WaitGroup: a Finish that gives up
	// waiting must not leave a waiter that a later upload could trip over.
	writers int
	drained chan struct{}
	// removed is set when Cancel or idle expiry takes the session away; no
	// upload is admitted after that.
	removed bool
	// ownsDir is true when this session created its snapshot folder, so Cancel
	// and expiry know the folder is theirs to remove (EBS-202).
	ownsDir bool
}

// BeginWrite admits an upload into the session, or reports false once Finish
// has started. Every true must be paired with EndWrite.
func (s *BackupSession) BeginWrite() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finishing || s.removed {
		return false
	}
	if s.writers == 0 {
		s.drained = make(chan struct{})
	}
	s.writers++
	return true
}

// EndWrite marks an upload admitted by BeginWrite as done.
func (s *BackupSession) EndWrite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writers--
	if s.writers == 0 {
		close(s.drained)
	}
}

// startFinishing closes the session to uploads; false if it already was, or
// if a Cancel or the idle cleanup is removing it.
func (s *BackupSession) startFinishing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finishing || s.removed {
		return false
	}
	s.finishing = true
	return true
}

// stopFinishing reopens a session whose Finish gave up waiting.
func (s *BackupSession) stopFinishing() {
	s.mu.Lock()
	s.finishing = false
	s.mu.Unlock()
}

// waitWrites waits up to d for every admitted upload to end.
func (s *BackupSession) waitWrites(d time.Duration) bool {
	s.mu.Lock()
	if s.writers == 0 {
		s.mu.Unlock()
		return true
	}
	drained := s.drained
	s.mu.Unlock()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-drained:
		return true
	case <-timer.C:
		return false
	}
}

// claimRemoval marks the session removed unless it is finishing or an upload
// is still writing, all under one lock so no upload can slip in between.
func (s *BackupSession) claimRemoval() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.removed:
		// Another Cancel or the idle cleanup already has it; only the first
		// remover deletes the folder and releases the snapshot.
		return ErrSessionGone
	case s.finishing:
		return ErrFinishing
	case s.writers > 0:
		return ErrUploadsBusy
	}
	s.removed = true
	return nil
}

func (s *BackupSession) isRemoved() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removed
}

func (s *BackupSession) isFinishing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finishing
}

func (s *BackupSession) Touch() {
	s.mu.Lock()
	s.lastAccess = time.Now()
	s.mu.Unlock()
}

// ReserveIndex claims an index file name for this session. It reports false when
// the name was already taken, so a second upload under the same name is refused
// instead of silently replacing the first (EBS-203).
func (s *BackupSession) ReserveIndex(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.indexNames[name] {
		return false
	}
	if s.indexNames == nil {
		s.indexNames = map[string]bool{}
	}
	s.indexNames[name] = true
	return true
}

// ReleaseIndex gives back a name whose upload failed.
func (s *BackupSession) ReleaseIndex(name string) {
	s.mu.Lock()
	delete(s.indexNames, name)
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

	// maxSessions caps total concurrent sessions; maxPerUser caps per owner
	// (EBS-115). Zero means unlimited (used by some tests).
	maxSessions int
	maxPerUser  int

	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
}

func NewSessionManager(stores *ds.Manager) *SessionManager {
	sm := &SessionManager{
		sessions:    make(map[string]*BackupSession),
		stores:      stores,
		timeout:     6 * time.Hour,
		maxSessions: DefaultMaxSessions,
		maxPerUser:  DefaultMaxSessionsPerUser,
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
	}
	go sm.cleanup()
	return sm
}

// SetLimits overrides the concurrent-session caps (EBS-115). A non-positive
// value leaves that cap unlimited. Intended for configuration at startup.
func (sm *SessionManager) SetLimits(maxSessions, maxPerUser int) {
	sm.mu.Lock()
	sm.maxSessions = maxSessions
	sm.maxPerUser = maxPerUser
	sm.mu.Unlock()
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

// Create opens a new backup session with no owner attribution. Prefer
// CreateForOwner from the API so the per-user cap applies (EBS-115).
func (sm *SessionManager) Create(storeName, backupType, backupID string, backupTime time.Time) (*BackupSession, error) {
	return sm.CreateForOwner(storeName, backupType, backupID, backupTime, "")
}

// CreateForOwner opens a new backup session attributed to owner (user ID), used
// to enforce the per-user concurrency cap (EBS-115). owner may be empty.
func (sm *SessionManager) CreateForOwner(storeName, backupType, backupID string, backupTime time.Time, owner string) (*BackupSession, error) {
	if !validTypes[backupType] {
		return nil, fmt.Errorf("invalid backup type: %s (must be vm, ct, or host)", backupType)
	}
	// Validate backup_id against a strict charset BEFORE it ever touches a path
	// (EBS-112). This rejects separators, traversal ("..") and other unsafe
	// tokens up front.
	if err := validateBackupID(backupID); err != nil {
		log.Printf("[SECURITY] session.backup_id_rejected owner=%q store=%q reason=%q",
			ownerOrAnon(owner), storeName, err.Error())
		return nil, err
	}

	cfg := sm.stores.Get(storeName)
	if cfg == nil {
		return nil, fmt.Errorf("datastore '%s' not found", storeName)
	}

	ts := backupTime.UTC().Format("2006-01-02T15:04:05Z")
	snapDir := filepath.Join(cfg.Path, backupType, backupID, ts)
	// Defence in depth (EBS-112): even with the charset check above, confirm the
	// resolved snapshot dir is confined to the datastore root before creating it.
	// A backup_id that somehow escaped validation (or a future relaxation of it)
	// must never let MkdirAll write outside the datastore.
	if !confinedWithin(cfg.Path, snapDir) {
		log.Printf("[SECURITY] session.backup_id_rejected owner=%q store=%q reason=%q",
			ownerOrAnon(owner), storeName, "resolved snapshot dir escapes datastore root")
		return nil, fmt.Errorf("invalid backup_id %q: escapes datastore root", backupID)
	}

	// Enforce concurrency caps under the same lock that registers the session, so
	// the count cannot be raced past the limit (EBS-115). The cap check and the
	// insert must be atomic; the heavier filesystem work below is reserved first.
	sm.mu.Lock()
	for _, other := range sm.sessions {
		if other.SnapDir == snapDir {
			sm.mu.Unlock()
			return nil, ErrSnapshotExists
		}
	}
	if _, err := os.Stat(filepath.Join(snapDir, "index.json")); err == nil {
		sm.mu.Unlock()
		return nil, ErrSnapshotExists
	}
	if sm.maxSessions > 0 && len(sm.sessions) >= sm.maxSessions {
		sm.mu.Unlock()
		return nil, fmt.Errorf("%w: %d active (limit %d)", ErrTooManySessions, len(sm.sessions), sm.maxSessions)
	}
	if owner != "" && sm.maxPerUser > 0 {
		userCount := 0
		for _, s := range sm.sessions {
			if s.Owner == owner {
				userCount++
			}
		}
		if userCount >= sm.maxPerUser {
			sm.mu.Unlock()
			return nil, fmt.Errorf("%w: %d active for this user (limit %d)", ErrTooManySessions, userCount, sm.maxPerUser)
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
		StorePath:  cfg.Path,
		Owner:      owner,
		lastAccess: now,
	}
	sm.sessions[session.ID] = session
	sm.mu.Unlock()

	// Counted before the first folder is made, so a start that fails part-way
	// still tells the next cleanup to look (EBS-189).
	bkp.MarkChanged(cfg.Path)

	// Filesystem setup happens after the slot is reserved. If it fails, release
	// the slot so a failed Create does not permanently consume a cap slot.
	if err := os.MkdirAll(filepath.Dir(snapDir), 0700); err != nil {
		sm.releaseSlot(session.ID)
		return nil, fmt.Errorf("create snapshot dir: %w", err)
	}
	// Mkdir, not MkdirAll, so we know whether the folder is ours to clean up. A
	// leftover folder without index.json is reused but never removed by us.
	switch err := os.Mkdir(snapDir, 0700); {
	case err == nil:
		session.ownsDir = true
	case !errors.Is(err, os.ErrExist):
		sm.releaseSlot(session.ID)
		return nil, fmt.Errorf("create snapshot dir: %w", err)
	}

	cs := bkp.NewChunkStore(cfg.Path)
	if !cs.IsInitialized() {
		if err := cs.Init(); err != nil {
			sm.releaseSlot(session.ID)
			return nil, fmt.Errorf("init chunk store: %w", err)
		}
	}

	log.Printf("[backup] session %s created: store=%s type=%s id=%s", session.ID[:8], storeName, backupType, backupID)
	return session, nil
}

// releaseSlot removes a session that failed to fully initialize, freeing its
// cap slot (EBS-115).
func (sm *SessionManager) releaseSlot(id string) {
	sm.mu.Lock()
	delete(sm.sessions, id)
	sm.mu.Unlock()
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

// Finish writes the session's manifest. The session stays registered until the
// manifest is on disk, so no second session for the same snapshot is admitted,
// and GC and prune keep treating the folder as in flight. If Finish fails, the
// folder is cleaned up as a cancel would (EBS-209).
func (sm *SessionManager) Finish(sessionID string) (m *chunkfmt.Manifest, err error) {
	// Look the session up and claim it under the manager lock, so a Cancel or
	// idle expiry sees either no session or a finishing one, never one Finish
	// is about to claim.
	sm.mu.RLock()
	s := sm.sessions[sessionID]
	if afterLookup != nil {
		afterLookup()
	}
	started := s != nil && s.startFinishing()
	sm.mu.RUnlock()
	if s == nil {
		return nil, fmt.Errorf("session not found")
	}
	if !started {
		if s.isRemoved() {
			return nil, ErrSessionGone
		}
		return nil, ErrFinishing
	}
	bkp.MarkChanged(s.StorePath)
	// Wait for uploads already admitted, but not forever: one that stalls
	// reopens the session so the client can retry or cancel.
	if !s.waitWrites(finishWait) {
		s.stopFinishing()
		return nil, ErrUploadsBusy
	}
	if IsSealedPathFormat(s.PathFormat) {
		if verr := ValidateSealedDirForFormat(s.SnapDir, s.PathFormat); verr != nil {
			s.stopFinishing()
			return nil, fmt.Errorf("%w: %v", ErrIncompleteSealed, verr)
		}
	}
	defer func() {
		if err != nil {
			s.removeOwnDir()
		}
		sm.mu.Lock()
		delete(sm.sessions, sessionID)
		sm.mu.Unlock()
	}()
	if beforeManifest != nil {
		beforeManifest()
	}
	chunks := s.ChunkCount()

	m, err = chunkfmt.BuildManifest(s.SnapDir, s.BackupType, s.BackupID, s.BackupTime, chunks)
	if err != nil {
		return nil, fmt.Errorf("build manifest: %w", err)
	}
	m.PathFormat = s.PathFormat

	// Chunks were stored encrypted at rest (SA-004); mark the manifest so verify
	// and restore know to decrypt, and sign it with the datastore's HMAC subkey
	// — a key independent of the chunk-encryption key (SA-006). The signature is
	// verified on every read/restore/verify and lets tampering be detected.
	cfg := sm.stores.Get(s.Store)
	if cfg == nil {
		return nil, fmt.Errorf("datastore '%s' not found", s.Store)
	}
	mk, kerr := chunkfmt.LoadOrCreateMasterKey(cfg.Path)
	if kerr != nil {
		return nil, fmt.Errorf("load datastore key: %w", kerr)
	}
	m.Encrypted = true
	hmacKey := mk.HMACKey()
	if serr := chunkfmt.SignManifestStruct(m, hmacKey); serr != nil {
		return nil, fmt.Errorf("sign manifest: %w", serr)
	}

	if werr := chunkfmt.WriteManifestNew(s.SnapDir, m); werr != nil {
		if errors.Is(werr, chunkfmt.ErrManifestExists) {
			return nil, ErrSnapshotExists
		}
		return nil, fmt.Errorf("write manifest: %w", werr)
	}

	// The server now knows it has this backup: cleanup pauses if it vanishes.
	bkp.NoteSnapshotPublished(s.StorePath, s.SnapDir)

	log.Printf("[backup] session %s finished: %d chunks, %d files", sessionID[:8], chunks, len(m.Files))
	return m, nil
}

func (sm *SessionManager) Cancel(sessionID string) error {
	sm.mu.Lock()
	s := sm.sessions[sessionID]
	if s == nil {
		sm.mu.Unlock()
		return ErrSessionGone
	}
	// One step under the session's lock: refuse while finishing or while an
	// upload is writing (it keeps the snapshot reserved), otherwise mark the
	// session removed so an upload that looked it up a moment ago cannot
	// start writing into the folder about to be deleted.
	if err := s.claimRemoval(); err != nil {
		sm.mu.Unlock()
		return err
	}
	sm.mu.Unlock()

	// Remove the folder while the session still holds the snapshot, and only
	// then let the snapshot go, so a new session cannot take a folder that is
	// about to disappear.
	bkp.MarkChanged(s.StorePath)
	s.removeOwnDir()
	sm.mu.Lock()
	delete(sm.sessions, sessionID)
	sm.mu.Unlock()
	log.Printf("[backup] session %s cancelled", sessionID[:8])
	return nil
}

// removeOwnDir deletes the snapshot folder only if this session created it and
// no manifest has been published there, so cancel and expiry can never take a
// finished backup with them (EBS-202).
func (s *BackupSession) removeOwnDir() {
	if !s.ownsDir {
		return
	}
	if _, err := os.Stat(filepath.Join(s.SnapDir, "index.json")); err == nil {
		return
	}
	os.RemoveAll(s.SnapDir)
}

func (sm *SessionManager) ActiveCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessions)
}

// ActiveSnapDirs returns the snapshot directory of every in-flight session. A
// session is in-flight exactly while it is in the map: Cancel and the idle
// cleanup delete it, and Finish only once the manifest is written. Used by GC and prune to avoid touching a backup
// that is still uploading (EBS-107). Implements backup.ActiveSessions.
func (sm *SessionManager) ActiveSnapDirs() []string {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	dirs := make([]string, 0, len(sm.sessions))
	for _, s := range sm.sessions {
		dirs = append(dirs, s.SnapDir)
	}
	return dirs
}

// OldestActiveStart returns the CreatedAt of the oldest in-flight session and
// true, or the zero time and false when none is active. GC uses it as a liveness
// floor: a chunk written at or after this instant may belong to an in-flight
// backup whose index has not landed yet, so it must not be swept (EBS-107).
// Implements backup.ActiveSessions.
func (sm *SessionManager) OldestActiveStart() (time.Time, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	var oldest time.Time
	found := false
	for _, s := range sm.sessions {
		if !found || s.CreatedAt.Before(oldest) {
			oldest = s.CreatedAt
			found = true
		}
	}
	return oldest, found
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
			sm.expireIdle(now)
		}
	}
}

// expireIdle drops sessions idle for longer than the timeout as of now.
func (sm *SessionManager) expireIdle(now time.Time) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for id, s := range sm.sessions {
		s.mu.Lock()
		idle := now.Sub(s.lastAccess)
		s.mu.Unlock()
		if idle > sm.timeout && s.claimRemoval() == nil {
			bkp.MarkChanged(s.StorePath)
			s.removeOwnDir()
			delete(sm.sessions, id)
			log.Printf("[backup] session %s expired (idle %s)", id[:8], idle.Round(time.Minute))
		}
	}
}
