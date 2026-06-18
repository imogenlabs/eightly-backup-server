package config

import "time"

// APIToken represents a user-scoped API token for programmatic access.
// The token secret itself is never stored — only its SHA256 hash. The
// plaintext token is shown to the caller once, at creation time.
type APIToken struct {
	Name    string `json:"name"`
	UserID  string `json:"userid"`
	TokenID string `json:"token_id"`
	// Role is the privilege the token grants. It is stamped at creation time
	// from the minting user's role and must never exceed it. An empty Role is
	// treated as the least-privileged ("user") by the authorization layer.
	Role       string    `json:"role,omitempty"`
	SecretHash string    `json:"secret_hash,omitempty"`
	Expire     string    `json:"expire"`
	Comment    string    `json:"comment"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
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
