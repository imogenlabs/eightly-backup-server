//go:build !windows

package agent

import "os/exec"

// hookCommand builds the sh -c invocation for one operator-supplied hook.
//
// SECURITY (SA-031 / EBS-102): hook comes exclusively from the operator's own
// -pre/-post CLI flags, never from the server or a backup.
func hookCommand(hook string) *exec.Cmd {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	return exec.Command("sh", "-c", hook)
}
