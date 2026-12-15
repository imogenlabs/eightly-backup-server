//go:build linux

package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

func readPasswordFromTerminal(f *os.File) (string, bool, error) {
	fd := int(f.Fd())
	state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", false, nil
	}
	noEcho := *state
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	noEcho.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return "", true, err
	}
	defer withTerminalSignalRestore(func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, state) }, os.Interrupt, unix.SIGTERM)()
	pw, err := readLineExact(f)
	return pw, true, err
}
