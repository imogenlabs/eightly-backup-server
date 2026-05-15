package config

import "time"

// APIToken represents a user-scoped API token for programmatic access.
type APIToken struct {
	Name      string    `json:"name"`
	UserID    string    `json:"userid"`
	TokenID   string    `json:"token_id"`
	Expire    string    `json:"expire"`
	Comment   string    `json:"comment"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

func (t APIToken) getName() string { return t.Name }

// Permission represents an access control entry (ACL) binding a
// user or group to a role at a given path.
type Permission struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	UGID      string    `json:"ugid"`
	Role      string    `json:"role"`
	Propagate bool      `json:"propagate"`
	CreatedAt time.Time `json:"created_at"`
}

func (p Permission) getName() string { return p.Name }
