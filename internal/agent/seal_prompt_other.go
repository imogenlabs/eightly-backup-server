//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package agent

import "os"

func readPasswordFromTerminal(*os.File) (string, bool, error) {
	return "", false, nil
}
