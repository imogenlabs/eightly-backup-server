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
	tokens.load()
	enrolltokens := &Store[EnrollToken]{filePath: filepath.Join(dir, "enroll-tokens.json")}
	// enrolltokens.load() was missing: items stayed nil, which ranges fine but
	// makes the first save() write `null` instead of `[]` (EBS-147).
	enrolltokens.load()
	// S3Targets was left nil entirely, so any handler test touching it
	// nil-dereferenced.
	s3 := &Store[S3Target]{filePath: filepath.Join(dir, "s3-targets.json")}
	s3.load()
	perms := &Store[Permission]{filePath: filepath.Join(dir, "permissions.json")}
	perms.load()
	return &Manager{
		Remotes:        remotes,
		S3Targets:      s3,
		TrafficControl: tc,
		Notifications:  notif,
		APITokens:      tokens,
		EnrollTokens:   enrolltokens,
		Permissions:    perms,
	}
}

// SetBasePath redirects config storage for tests and returns a restore function.
// Callers must not change this process-wide path in parallel tests.
func SetBasePath(dir string) (restore func()) {
	previous := basePath
	basePath = filepath.Clean(dir) + string(filepath.Separator)
	return func() { basePath = previous }
}
