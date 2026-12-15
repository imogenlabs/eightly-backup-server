//go:build windows

package agent

import (
	"os/exec"
	"syscall"
)

// hookCommand builds the cmd.exe invocation for one operator-supplied hook.
//
// Go's default Windows argument quoting escapes embedded quotes with
// backslashes (\"...\"), which cmd.exe does not understand. Passing the full
// command line through SysProcAttr.CmdLine with /S /C "<hook>" makes cmd.exe
// strip only the outer pair of quotes and run the hook text verbatim.
//
// SECURITY (SA-031 / EBS-102): hook comes exclusively from the operator's own
// -pre/-post CLI flags, never from the server or a backup.
func hookCommand(hook string) *exec.Cmd {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.Command("cmd")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: `cmd /S /C "` + hook + `"`,
	}
	return cmd
}
