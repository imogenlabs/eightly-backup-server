package datastore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

const configPath = "/var/lib/eightly-backup/datastores.json"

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
		return nil, fmt.Errorf("invalid datastore name: must be alphanumeric")
	}
	if path == "" {
		return nil, fmt.Errorf("path is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, s := range m.stores {
		if s.Name == name {
			return nil, fmt.Errorf("datastore '%s' already exists", name)
		}
	}

	// The datastore root holds all backup data; restrict to owner (SA-020 / EBS-91).
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, fmt.Errorf("cannot create directory %s: %w", path, err)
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
		return nil, err
	}
	return &c, nil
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
	return m.save()
}
