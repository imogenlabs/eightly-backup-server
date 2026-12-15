//go:build darwin || freebsd || openbsd || netbsd

package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

func readPasswordFromTerminal(f *os.File) (string, bool, error) {
	fd := int(f.Fd())
	state, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return "", false, nil
	}
	noEcho := *state
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	noEcho.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &noEcho); err != nil {
		return "", true, err
	}
	defer withTerminalSignalRestore(func() { _ = unix.IoctlSetTermios(fd, unix.TIOCSETA, state) }, os.Interrupt, unix.SIGTERM)()
	pw, err := readLineExact(f)
	return pw, true, err
}
