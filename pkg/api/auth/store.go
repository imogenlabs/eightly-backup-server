package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const DefaultUsersPath = "/etc/eightly-backup/users.json"
const bcryptCost = 12

// Password length bounds (SA-024 / EBS-95). bcrypt only hashes the first 72
// bytes of the input and silently ignores the rest, so a password longer than
// that is a security surprise: trailing characters never affect the hash. We
// reject anything over the limit up front rather than let users believe a long
// password is fully protecting them.
const (
	minPasswordLen = 6
	maxPasswordLen = 72
)

func validatePassword(p string) error {
	if len(p) < minPasswordLen {
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	// bcrypt truncates at 72 bytes; len() on a Go string counts bytes, which is
	// exactly the unit bcrypt cares about.
	if len(p) > maxPasswordLen {
		return fmt.Errorf("password must be at most %d bytes", maxPasswordLen)
	}
	return nil
}

type Store struct {
	mu    sync.RWMutex
	path  string
	users []User
}

func NewStore(path string) (*Store, error) {
	if path == "" {
		path = DefaultUsersPath
	}
	s := &Store{path: path}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		s.users = []User{}
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		s.users = []User{}
		return nil
	}
	var users []User
	if err := json.Unmarshal(data, &users); err != nil {
		return fmt.Errorf("parse %s: %w", s.path, err)
	}
	s.users = users
	return nil
}

func (s *Store) save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.users, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users)
}

func (s *Store) List() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, len(s.users))
	copy(out, s.users)
	return out
}

func (s *Store) ByID(id string) *User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.users {
		if s.users[i].ID == id {
			u := s.users[i]
			return &u
		}
	}
	return nil
}

func (s *Store) ByUsername(username string) *User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	un := strings.ToLower(username)
	for i := range s.users {
		if strings.ToLower(s.users[i].Username) == un {
			u := s.users[i]
			return &u
		}
	}
	return nil
}

func (s *Store) Create(username, email, role, plaintextPassword string, mustChange bool) (*User, error) {
	if username = strings.TrimSpace(username); username == "" {
		return nil, fmt.Errorf("username required")
	}
	if role != "admin" && role != "user" {
		return nil, fmt.Errorf("role must be admin or user")
	}
	if err := validatePassword(plaintextPassword); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	un := strings.ToLower(username)
	for _, u := range s.users {
		if strings.ToLower(u.Username) == un {
			return nil, fmt.Errorf("username already exists")
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(plaintextPassword), bcryptCost)
	if err != nil {
		return nil, err
	}
	u := User{
		ID:                 uuid.New().String(),
		Username:           username,
		Email:              email,
		Role:               role,
		PasswordHash:       string(hash),
		MustChangePassword: mustChange,
		CreatedAt:          time.Now().UTC(),
	}
	s.users = append(s.users, u)
	if err := s.save(); err != nil {
		s.users = s.users[:len(s.users)-1]
		return nil, err
	}
	return &u, nil
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.users {
		if s.users[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("user not found")
	}
	if s.users[idx].Role == "admin" {
		admins := 0
		for _, u := range s.users {
			if u.Role == "admin" {
				admins++
			}
		}
		if admins <= 1 {
			return fmt.Errorf("cannot delete the last admin")
		}
	}
	s.users = append(s.users[:idx], s.users[idx+1:]...)
	return s.save()
}

func (s *Store) Update(id string, email, role, newPassword string, mustChange *bool) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].ID != id {
			continue
		}
		if email != "" {
			s.users[i].Email = email
		}
		if role != "" {
			if role != "admin" && role != "user" {
				return nil, fmt.Errorf("role must be admin or user")
			}
			if s.users[i].Role == "admin" && role != "admin" {
				admins := 0
				for _, u := range s.users {
					if u.Role == "admin" && u.ID != id {
						admins++
					}
				}
				if admins == 0 {
					return nil, fmt.Errorf("cannot demote the last admin")
				}
			}
			if s.users[i].Role != role {
				// Role change is a privilege change: revoke prior sessions so a
				// demoted user's old cookie can't keep its old role (SA-018).
				s.users[i].TokenVersion++
			}
			s.users[i].Role = role
		}
		if newPassword != "" {
			if err := validatePassword(newPassword); err != nil {
				return nil, err
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcryptCost)
			if err != nil {
				return nil, err
			}
			s.users[i].PasswordHash = string(hash)
			// A password change must invalidate all prior sessions (SA-018).
			s.users[i].TokenVersion++
		}
		if mustChange != nil {
			s.users[i].MustChangePassword = *mustChange
		}
		if err := s.save(); err != nil {
			return nil, err
		}
		u := s.users[i]
		return &u, nil
	}
	return nil, fmt.Errorf("user not found")
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy"), bcrypt.MinCost)

func (s *Store) Authenticate(username, password string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	un := strings.ToLower(username)
	var found *int
	for i := range s.users {
		if strings.ToLower(s.users[i].Username) == un {
			idx := i
			found = &idx
			break
		}
	}
	if found == nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return nil, fmt.Errorf("invalid username or password")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(s.users[*found].PasswordHash), []byte(password)); err != nil {
		return nil, fmt.Errorf("invalid username or password")
	}
	s.users[*found].LastLoginAt = time.Now().UTC()
	_ = s.save()
	u := s.users[*found]
	return &u, nil
}

// BumpTokenVersion increments a user's token version, invalidating every
// session cookie previously issued for that user (SA-018). Used on logout.
// Password and role changes bump the version inside Update so callers don't
// have to remember. Returns the new version, or an error if the user is gone.
func (s *Store) BumpTokenVersion(id string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].ID == id {
			s.users[i].TokenVersion++
			if err := s.save(); err != nil {
				s.users[i].TokenVersion--
				return 0, err
			}
			return s.users[i].TokenVersion, nil
		}
	}
	return 0, fmt.Errorf("user not found")
}

// TokenVersionOf returns the current token version for a user, or 0 if unknown.
func (s *Store) TokenVersionOf(id string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.users {
		if s.users[i].ID == id {
			return s.users[i].TokenVersion
		}
	}
	return 0
}

func (s *Store) VerifyPassword(id, password string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if u.ID == id {
			return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) == nil
		}
	}
	return false
}
