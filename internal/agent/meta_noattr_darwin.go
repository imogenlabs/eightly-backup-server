package agent

import "golang.org/x/sys/unix"

// errNoAttr is what macOS returns for an attribute that is not there.
const errNoAttr = unix.ENOATTR
