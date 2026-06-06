//go:build !windows

package agent

import "fmt"

// newSnapshot on non-Windows platforms only supports passthrough; VSS is
// Windows-specific. Linux/macOS app-consistency is achieved with pre/post hooks.
func newSnapshot(useVSS bool, paths []string, logf func(string, ...interface{})) (snapshot, error) {
	if useVSS {
		return nil, fmt.Errorf("point-in-time snapshot (-snapshot) is only supported on Windows; use -pre/-post hooks for app consistency on this OS")
	}
	return passthrough{}, nil
}
