package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

const defaultBasePath = "/var/lib/eightly-backup/"

// Tests redirect storage with SetBasePath; production keeps the default.
var basePath = defaultBasePath

var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

// Remote represents a remote EBS server connection.
type Remote struct {
	Name         string    `json:"name"`
	Host         string    `json:"host"`
	Port         int       `json:"port"`
	AuthID       string    `json:"auth_id"`
	Token        string    `json:"token,omitempty"` // bearer API token for inter-server sync; masked on read
	Fingerprint  string    `json:"fingerprint"`
	Comment      string    `json:"comment"`
	AllowPrivate bool      `json:"allow_private"` // opt-in: permit loopback/RFC1918/link-local targets
	CreatedAt    time.Time `json:"created_at"`
}

// HasToken reports whether a bearer token is stored, without exposing it.
func (r Remote) HasToken() bool { return r.Token != "" }

// S3Target is an S3-compatible cloud destination (AWS/B2/R2/Wasabi) that a
// datastore can push an encrypted, deduplicated, optionally Object-Lock-immutable
// offsite copy to.
type S3Target struct {
	Name           string    `json:"name"`
	Endpoint       string    `json:"endpoint"` // host[:port], e.g. s3.us-west-004.backblazeb2.com
	Bucket         string    `json:"bucket"`
	Region         string    `json:"region"`
	AccessKeyID    string    `json:"access_key_id"`
	SecretKey      string    `json:"secret_key,omitempty"` // masked on read; never returned
	Prefix         string    `json:"prefix"`               // optional key prefix within the bucket
	UseSSL         bool      `json:"use_ssl"`
	ObjectLockDays int       `json:"object_lock_days"` // >0 = write objects immutable for N days
	Comment        string    `json:"comment"`
	AllowPrivate   bool      `json:"allow_private"` // opt-in: permit loopback/RFC1918/link-local endpoints
	CreatedAt      time.Time `json:"created_at"`
}

func (t S3Target) getName() string { return t.Name }

// HasSecret reports whether a secret key is stored, without exposing it.
func (t S3Target) HasSecret() bool { return t.SecretKey != "" }

// TrafficRule defines bandwidth limits for backup traffic.
type TrafficRule struct {
	Name      string    `json:"name"`
	RateIn    string    `json:"rate_in"`
	RateOut   string    `json:"rate_out"`
	BurstIn   string    `json:"burst_in"`
	BurstOut  string    `json:"burst_out"`
	Network   string    `json:"network"`
	Timeframe string    `json:"timeframe"`
	Comment   string    `json:"comment"`
	CreatedAt time.Time `json:"created_at"`
}

// Notification defines a notification target (SMTP, webhook, gotify).
type Notification struct {
	Name         string    `json:"name"`
	Type         string    `json:"type"`
	Endpoint     string    `json:"endpoint"`
	Comment      string    `json:"comment"`
	Enabled      bool      `json:"enabled"`
	AllowPrivate bool      `json:"allow_private"` // opt-in: permit loopback/RFC1918/link-local targets
	CreatedAt    time.Time `json:"created_at"`
}

// named is the interface that all config items must satisfy.
type named interface {
	getName() string
}

// validator is optionally implemented by config items to validate themselves on
// save (e.g. SSRF egress checks on stored endpoints). Items that don't
// implement it are saved as-is.
type validator interface {
	validate() error
}

// runValidate invokes an item's validate() if it implements validator.
func runValidate(item any) error {
	if v, ok := item.(validator); ok {
		return v.validate()
	}
	return nil
}

func (r Remote) getName() string       { return r.Name }
func (t TrafficRule) getName() string  { return t.Name }
func (n Notification) getName() string { return n.Name }

// Store is a generic JSON-file-backed config store.
type Store[T named] struct {
	mu       sync.RWMutex
	items    []T
	filePath string
}

func newStore[T named](filename string) (*Store[T], error) {
	s := &Store[T]{filePath: basePath + filename}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store[T]) load() error {
	data, err := platform.ReadJSONWithRecovery(s.filePath)
	if errors.Is(err, platform.ErrNoStore) {
		s.items = []T{}
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		s.items = []T{}
		return nil
	}
	var items []T
	if err := json.Unmarshal(data, &items); err != nil {
		return err
	}
	if hasSealedSecrets[T]() {
		key, err := configKey(s.filePath)
		if err != nil {
			return fmt.Errorf("config key: %w", err)
		}
		if err := unsealItems(key, items); err != nil {
			return fmt.Errorf("decrypt config secrets: %w", err)
		}
	}
	s.items = items
	return nil
}

func (s *Store[T]) save() error {
	items := s.items
	if hasSealedSecrets[T]() {
		key, err := configKey(s.filePath)
		if err != nil {
			return fmt.Errorf("config key: %w", err)
		}
		sealed, err := sealItems(key, s.items)
		if err != nil {
			return fmt.Errorf("encrypt config secrets: %w", err)
		}
		items = sealed
	}
	return platform.AtomicWriteJSON(s.filePath, items)
}

func (s *Store[T]) List() []T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]T, len(s.items))
	copy(out, s.items)
	return out
}

func (s *Store[T]) Get(name string) *T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.items {
		if s.items[i].getName() == name {
			item := s.items[i]
			return &item
		}
	}
	return nil
}

func (s *Store[T]) Create(item T) (*T, error) {
	name := item.getName()
	if !validName.MatchString(name) {
		return nil, fmt.Errorf("invalid name: must start with alphanumeric and contain only alphanumerics, dashes, underscores")
	}
	if err := runValidate(item); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.items {
		if existing.getName() == name {
			return nil, fmt.Errorf("'%s' already exists", name)
		}
	}

	s.items = append(s.items, item)
	if err := s.save(); err != nil {
		s.items = s.items[:len(s.items)-1]
		return nil, err
	}
	created := s.items[len(s.items)-1]
	return &created, nil
}

func (s *Store[T]) Update(name string, item T) (*T, error) {
	// The incoming item carries its own name, and it need not match the name
	// being updated — so Update can rename. It must therefore apply the same
	// name rules Create does, or an item can be renamed to something Create
	// would have rejected outright (EBS-146).
	newName := item.getName()
	if !validName.MatchString(newName) {
		return nil, fmt.Errorf("invalid name: must start with alphanumeric and contain only alphanumerics, dashes, underscores")
	}
	if err := runValidate(item); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.items {
		if s.items[i].getName() == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("'%s' not found", name)
	}

	// A rename must not collide with another entry. Without this, two items can
	// share a name and Get silently resolves whichever comes first.
	if newName != name {
		for i, existing := range s.items {
			if i != idx && existing.getName() == newName {
				return nil, fmt.Errorf("'%s' already exists", newName)
			}
		}
	}

	old := s.items[idx]
	s.items[idx] = item
	if err := s.save(); err != nil {
		s.items[idx] = old
		return nil, err
	}
	updated := s.items[idx]
	return &updated, nil
}

func (s *Store[T]) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.items {
		if s.items[i].getName() == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("'%s' not found", name)
	}
	// Roll back on save failure, as Create and Update do. Without this, a failed
	// write leaves the item gone from memory but still on disk, so the store
	// silently disagrees with its own file until the process restarts (EBS-146).
	removed := s.items[idx]
	s.items = append(s.items[:idx], s.items[idx+1:]...)
	if err := s.save(); err != nil {
		s.items = append(s.items, removed)
		copy(s.items[idx+1:], s.items[idx:])
		s.items[idx] = removed
		return err
	}
	return nil
}

// Manager holds all config stores.
type Manager struct {
	Remotes        *Store[Remote]
	S3Targets      *Store[S3Target]
	TrafficControl *Store[TrafficRule]
	Notifications  *Store[Notification]
	APITokens      *Store[APIToken]
	EnrollTokens   *Store[EnrollToken]
	Permissions    *Store[Permission]

	// enrollMu serializes ConsumeEnrollToken. The store's own RWMutex is not
	// enough: consuming is a read-modify-write across two separately-locked
	// calls (List then Update), so without this two concurrent enrollments can
	// both see Used==false and both consume a single-use token (EBS-147).
	enrollMu sync.Mutex
}

func NewManager() (*Manager, error) {
	remotes, err := newStore[Remote]("remotes.json")
	if err != nil {
		return nil, fmt.Errorf("load remotes: %w", err)
	}
	s3targets, err := newStore[S3Target]("s3-targets.json")
	if err != nil {
		return nil, fmt.Errorf("load s3-targets: %w", err)
	}
	tc, err := newStore[TrafficRule]("traffic-control.json")
	if err != nil {
		return nil, fmt.Errorf("load traffic-control: %w", err)
	}
	notif, err := newStore[Notification]("notifications.json")
	if err != nil {
		return nil, fmt.Errorf("load notifications: %w", err)
	}
	tokens, err := newStore[APIToken]("api-tokens.json")
	if err != nil {
		return nil, fmt.Errorf("load api-tokens: %w", err)
	}
	enrolltokens, err := newStore[EnrollToken]("enroll-tokens.json")
	if err != nil {
		return nil, fmt.Errorf("load enroll-tokens: %w", err)
	}
	perms, err := newStore[Permission]("permissions.json")
	if err != nil {
		return nil, fmt.Errorf("load permissions: %w", err)
	}
	return &Manager{
		Remotes:        remotes,
		S3Targets:      s3targets,
		TrafficControl: tc,
		Notifications:  notif,
		APITokens:      tokens,
		EnrollTokens:   enrolltokens,
		Permissions:    perms,
	}, nil
}
