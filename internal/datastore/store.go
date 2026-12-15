package datastore

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

const configPath = "/var/lib/eightly-backup/datastores.json"

// Sanitized errors for datastore creation. The underlying os.MkdirAll /
// AtomicWriteJSON errors carry the absolute server path, so they are logged
// server-side and never returned to the client (EBS-127). ErrInvalidName,
// ErrPathRequired and ErrAlreadyExists are caller-input validation errors that
// are safe to surface verbatim.
var (
	ErrCreateDir     = errors.New("could not create datastore directory")
	ErrSaveConfig    = errors.New("could not save datastore configuration")
	ErrInvalidName   = errors.New("invalid datastore name: must be alphanumeric")
	ErrPathRequired  = errors.New("path is required")
	ErrAlreadyExists = errors.New("datastore already exists")
)

var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

type Config struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Owner is the user ID of the account that created the datastore. Used for
	// multi-tenant isolation: non-admins may only access datastores they own
	// (SA-002). Empty Owner means legacy/unowned — admin-only access.
	Owner     string     `json:"owner,omitempty"`
	Comment   string     `json:"comment"`
	CreatedAt time.Time  `json:"created_at"`
	Removable bool       `json:"removable"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	// CleanupSchedule is how often the built-in retention and garbage
	// collection pass runs: one of Schedules. Empty means daily, for datastores
	// created before the option existed too (EBS-189).
	CleanupSchedule string `json:"cleanup_schedule,omitempty"`
	// RecoveryCheck is how often the built-in recovery check pass runs: one of
	// Schedules or "off". Empty means "weekly" (EBS-240).
	RecoveryCheck string `json:"recovery_check,omitempty"`
	// Inventoried is set once the server has written this datastore's list of
	// backups (<path>/.ebs-inventory.json). The list can itself be on an array
	// disk that is absent, so that it exists is kept here too (EBS-220).
	Inventoried bool `json:"inventoried,omitempty"`
}

// DefaultCleanupSchedule is what an unset CleanupSchedule means.
const DefaultCleanupSchedule = "daily"

// DefaultRecoveryCheck is what an unset RecoveryCheck means.
const (
	DefaultRecoveryCheck = "weekly"
	RecoveryCheckOff     = "off"
)

// ValidRecoveryCheck reports whether s is "off" or one of Schedules.
func ValidRecoveryCheck(s string) bool {
	return s == RecoveryCheckOff || ValidSchedule(s)
}

// EffectiveCleanupSchedule is the cleanup cadence in force, with the default
// filled in.
func (c Config) EffectiveCleanupSchedule() string {
	if c.CleanupSchedule == "" {
		return DefaultCleanupSchedule
	}
	return c.CleanupSchedule
}

// EffectiveRecoveryCheck is the recovery check cadence in force, with the
// default ("weekly") filled in.
func (c Config) EffectiveRecoveryCheck() string {
	if c.RecoveryCheck == "" {
		return DefaultRecoveryCheck
	}
	return c.RecoveryCheck
}

// ReadinessWindow is how recent a passing recovery check must be for this
// datastore's machines to count as ready: the recovery-check schedule's gap
// plus one day, never less than 7 days.
func (c Config) ReadinessWindow() time.Duration {
	const (
		day       = 24 * time.Hour
		minWindow = 7 * day
	)
	var gap time.Duration
	switch c.EffectiveRecoveryCheck() {
	case "hourly":
		gap = time.Hour
	case "daily":
		gap = day
	case "weekly":
		gap = 7 * day
	case "monthly":
		gap = 30 * day
	case RecoveryCheckOff:
		return minWindow
	default:
		return minWindow
	}
	if w := gap + day; w > minWindow {
		return w
	}
	return minWindow
}

type Manager struct {
	mu         sync.RWMutex
	stores     []Config
	configFile string
}

func NewManager() (*Manager, error) {
	m := &Manager{}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) path() string {
	if m.configFile != "" {
		return m.configFile
	}
	return configPath
}

func (m *Manager) load() error {
	data, err := platform.ReadJSONWithRecovery(m.path())
	if errors.Is(err, platform.ErrNoStore) {
		m.stores = []Config{}
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		m.stores = []Config{}
		return nil
	}
	var stores []Config
	if err := json.Unmarshal(data, &stores); err != nil {
		return err
	}
	m.stores = stores
	return nil
}

func (m *Manager) save() error {
	return platform.AtomicWriteJSON(m.path(), m.stores)
}

func (m *Manager) List() []Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Config, len(m.stores))
	copy(out, m.stores)
	return out
}

// AccessibleBy reports whether a caller may act on this datastore. Admins may
// access everything; non-admins only datastores they own. Unowned (legacy)
// datastores are admin-only. This is the default-deny core of multi-tenant
// isolation (SA-002).
//
// TODO(EBS-73): consult the ACL/permissions model (internal/config) to grant
// non-owners explicit access; today it is owner-only.
func (c *Config) AccessibleBy(userID string, isAdmin bool) bool {
	if isAdmin {
		return true
	}
	if c.Owner == "" {
		return false
	}
	return c.Owner == userID
}

func (m *Manager) Get(name string) *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.stores {
		if m.stores[i].Name == name {
			c := m.stores[i]
			return &c
		}
	}
	return nil
}

func (m *Manager) Create(name, path, comment, owner string) (*Config, error) {
	if !validName.MatchString(name) {
		return nil, ErrInvalidName
	}
	if path == "" {
		return nil, ErrPathRequired
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, s := range m.stores {
		if s.Name == name {
			return nil, ErrAlreadyExists
		}
	}

	// The datastore root holds all backup data; restrict to owner (SA-020 / EBS-91).
	if err := os.MkdirAll(path, 0700); err != nil {
		// The raw os.MkdirAll error exposes the absolute server path and OS
		// internals; log it server-side and hand the client a sanitized error
		// (EBS-127). ErrCreateDir lets the handler still pick the right status.
		log.Printf("[datastore] mkdir failed for datastore %q at %q: %v", name, path, err)
		return nil, ErrCreateDir
	}

	c := Config{
		Name:      name,
		Path:      path,
		Owner:     owner,
		Comment:   comment,
		CreatedAt: time.Now().UTC(),
	}
	m.stores = append(m.stores, c)
	if err := m.save(); err != nil {
		m.stores = m.stores[:len(m.stores)-1]
		// The AtomicWriteJSON error carries the config file path; log it and
		// return a sanitized sentinel (EBS-127).
		log.Printf("[datastore] save failed after creating datastore %q: %v", name, err)
		return nil, ErrSaveConfig
	}
	return &c, nil
}

// UpdateOptions applies the editable datastore options in one operation. Both
// arguments are optional: nil means "leave this field alone", so a caller can
// change one without silently clobbering the other (EBS-148).
//
// Prefer this over chaining UpdateComment + SetRemovable, which takes the lock
// and writes the file twice — if the second write fails, the first is already
// committed and the datastore is left half-updated.
func (m *Manager) UpdateOptions(name string, comment *string, removable *bool, cleanupSchedule *string, recoveryCheck *string) (*Config, error) {
	if cleanupSchedule != nil && !ValidSchedule(*cleanupSchedule) {
		return nil, fmt.Errorf("invalid cleanup schedule %q: must be one of %s", *cleanupSchedule, strings.Join(Schedules, ", "))
	}
	if recoveryCheck != nil && !ValidRecoveryCheck(*recoveryCheck) {
		return nil, fmt.Errorf("invalid recovery check schedule %q: must be %s or one of %s", *recoveryCheck, RecoveryCheckOff, strings.Join(Schedules, ", "))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.stores {
		if m.stores[i].Name != name {
			continue
		}
		old := m.stores[i]
		if comment != nil {
			m.stores[i].Comment = *comment
		}
		if removable != nil {
			m.stores[i].Removable = *removable
		}
		if cleanupSchedule != nil {
			m.stores[i].CleanupSchedule = *cleanupSchedule
		}
		if recoveryCheck != nil {
			m.stores[i].RecoveryCheck = *recoveryCheck
		}
		if err := m.save(); err != nil {
			m.stores[i] = old // don't leave memory disagreeing with disk
			return nil, err
		}
		c := m.stores[i]
		return &c, nil
	}
	return nil, fmt.Errorf("datastore '%s' not found", name)
}

func (m *Manager) UpdateComment(name, comment string) (*Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.stores {
		if m.stores[i].Name == name {
			m.stores[i].Comment = comment
			if err := m.save(); err != nil {
				return nil, err
			}
			c := m.stores[i]
			return &c, nil
		}
	}
	return nil, fmt.Errorf("datastore '%s' not found", name)
}

// SetRemovable flags a datastore as a removable/rotation disk (or clears it).
func (m *Manager) SetRemovable(name string, removable bool) (*Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.stores {
		if m.stores[i].Name == name {
			m.stores[i].Removable = removable
			if err := m.save(); err != nil {
				return nil, err
			}
			c := m.stores[i]
			return &c, nil
		}
	}
	return nil, fmt.Errorf("datastore '%s' not found", name)
}

// MarkSeen records the last time a removable datastore was observed mounted,
// so the watcher can alert when a rotation disk goes stale.
func (m *Manager) MarkSeen(name string, t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.stores {
		if m.stores[i].Name == name {
			tt := t.UTC()
			m.stores[i].LastSeen = &tt
			return m.save()
		}
	}
	return fmt.Errorf("datastore '%s' not found", name)
}

// InventoryStarted reports whether the datastore at path has a list of backups
// on record.
func (m *Manager) InventoryStarted(path string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.stores {
		if filepath.Clean(m.stores[i].Path) == filepath.Clean(path) {
			return m.stores[i].Inventoried
		}
	}
	return false
}

// MarkInventoryStarted records that the datastore at path has a list of
// backups. A path that is not a registered datastore is not an error: tools
// and tests collect folders the manager does not know.
func (m *Manager) MarkInventoryStarted(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.stores {
		if filepath.Clean(m.stores[i].Path) == filepath.Clean(path) {
			if m.stores[i].Inventoried {
				return nil
			}
			m.stores[i].Inventoried = true
			if err := m.save(); err != nil {
				// Not on disk, so not true: a later pass tries again.
				m.stores[i].Inventoried = false
				return err
			}
			return nil
		}
	}
	return nil
}

func (m *Manager) Delete(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i := range m.stores {
		if m.stores[i].Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("datastore '%s' not found", name)
	}
	m.stores = append(m.stores[:idx], m.stores[idx+1:]...)
	if err := m.save(); err != nil {
		return err
	}
	// Remove the datastore's job files too. A datastore later recreated with the
	// same name would otherwise inherit these dead jobs — including sync jobs
	// pointing at another tenant's remote (EBS-149). The config entry is already
	// gone and persisted, so a cleanup failure here must not fail the delete;
	// log it and move on.
	if err := DeleteJobStores(name); err != nil {
		log.Printf("[datastore] deleted %q but could not remove all its job files: %v", name, err)
	}
	return nil
}
