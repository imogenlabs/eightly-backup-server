package config

import "path/filepath"

// NewTestManager returns a Manager with all stores backed by files in dir.
// Intended for use in handler tests outside this package.
func NewTestManager(dir string) *Manager {
	remotes := &Store[Remote]{filePath: filepath.Join(dir, "remotes.json")}
	remotes.load()
	tc := &Store[TrafficRule]{filePath: filepath.Join(dir, "traffic-control.json")}
	tc.load()
	notif := &Store[Notification]{filePath: filepath.Join(dir, "notifications.json")}
	notif.load()
	tokens := &Store[APIToken]{filePath: filepath.Join(dir, "api-tokens.json")}
	enrolltokens := &Store[EnrollToken]{filePath: filepath.Join(dir, "enroll-tokens.json")}
	tokens.load()
	perms := &Store[Permission]{filePath: filepath.Join(dir, "permissions.json")}
	perms.load()
	return &Manager{
		Remotes:        remotes,
		TrafficControl: tc,
		Notifications:  notif,
		APITokens:      tokens,
		EnrollTokens:   enrolltokens,
		Permissions:    perms,
	}
}
