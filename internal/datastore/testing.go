package datastore

import "time"

// NewTestManager returns a Manager pre-loaded with the given configs.
// It does not read or write the on-disk config file.
// Intended for use in tests outside this package.
func NewTestManager(configs ...Config) *Manager {
	stores := make([]Config, len(configs))
	copy(stores, configs)
	return &Manager{stores: stores}
}

// NewTestManagerWithPath returns a Manager that persists to the given file.
// Use this in handler tests that need Create/Delete to succeed.
func NewTestManagerWithPath(configFile string, configs ...Config) *Manager {
	stores := make([]Config, len(configs))
	copy(stores, configs)
	return &Manager{stores: stores, configFile: configFile}
}

// TestConfig returns a Config suitable for testing.
func TestConfig(name, path string) Config {
	return Config{
		Name:      name,
		Path:      path,
		CreatedAt: time.Now().UTC(),
	}
}
