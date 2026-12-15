//go:build windows

package agent

import (
	"os"

	"golang.org/x/sys/windows"
)

func readPasswordFromTerminal(f *os.File) (string, bool, error) {
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return "", false, nil
	}
	noEcho := (mode &^ windows.ENABLE_ECHO_INPUT) | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, noEcho); err != nil {
		return "", true, err
	}
	defer withTerminalSignalRestore(func() { _ = windows.SetConsoleMode(h, mode) }, os.Interrupt)()
	pw, err := readLineExact(f)
	return pw, true, err
}
