//go:build !windows && !darwin

package agent

import "golang.org/x/sys/unix"

// errNoAttr is what Linux returns for an attribute that is not there.
const errNoAttr = unix.ENODATA
