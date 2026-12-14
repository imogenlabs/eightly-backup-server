//go:build !unix && !windows

package agent

import "errors"

func platformDiskFreeBytes(string) (uint64, error) {
	return 0, errors.New("free disk space check is not supported on this platform")
}
