//go:build darwin

package agent

import (
	"bytes"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Finding #16: interactive seal-setup must restore terminal echo if interrupted
// by SIGINT (Ctrl-C) while reading the password.
func TestReadPasswordFromTerminal_RestoresEchoOnSIGINT(t *testing.T) {
	if os.Getenv("EBS_TEST_PROMPT_CHILD") == "1" {
		_, _, _ = readPasswordFromTerminal(os.Stdin)
		os.Exit(0)
	}

	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx: %v", err)
	}
	defer unix.Close(masterFD)

	if err := unix.IoctlSetInt(masterFD, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatalf("TIOCPTYGRANT: %v", err)
	}
	if err := unix.IoctlSetInt(masterFD, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatalf("TIOCPTYUNLK: %v", err)
	}
	var nameBuf [128]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(masterFD), uintptr(unix.TIOCPTYGNAME), uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		t.Fatalf("TIOCPTYGNAME: %v", errno)
	}
	slaveName := string(bytes.TrimRight(nameBuf[:], "\x00"))
	slave, err := os.OpenFile(slaveName, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open slave PTY %s: %v", slaveName, err)
	}
	defer slave.Close()

	// Ensure ECHO starts enabled on the PTY.
	orig, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TIOCGETA)
	if err != nil {
		t.Fatalf("TIOCGETA: %v", err)
	}
	orig.Lflag |= unix.ECHO
	if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TIOCSETA, orig); err != nil {
		t.Fatalf("enable ECHO: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestReadPasswordFromTerminal_RestoresEchoOnSIGINT$")
	cmd.Env = append(os.Environ(), "EBS_TEST_PROMPT_CHILD=1")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}

	// Wait until the child has disabled ECHO on the PTY.
	deadline := time.Now().Add(5 * time.Second)
	disabled := false
	for time.Now().Before(deadline) {
		st, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TIOCGETA)
		if err == nil && st.Lflag&unix.ECHO == 0 {
			disabled = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !disabled {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("child never disabled ECHO on PTY")
	}

	// Interrupt the child as if the user pressed Ctrl-C.
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("send SIGINT: %v", err)
	}
	_ = cmd.Wait()

	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TIOCGETA)
	if err != nil {
		t.Fatalf("TIOCGETA after SIGINT: %v", err)
	}
	if after.Lflag&unix.ECHO == 0 {
		t.Fatal("terminal ECHO was left disabled after SIGINT during password prompt")
	}
}
