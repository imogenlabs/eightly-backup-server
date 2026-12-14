package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
)

// From the release review: when the scratch folder holding restored files
// could not be removed, the command fails and names the folder, even if the
// backup itself came back.
func TestCheckOutcomeFailsWhenScratchFolderStays(t *testing.T) {
	res := &agent.CheckResult{
		FilesChecked: 3, FilesTotal: 3, BytesChecked: 120,
		Duration: 25 * time.Millisecond, Outcome: agent.DryRunAllCameBack,
		ScratchDir: "/tmp/ebs-check-42",
		CleanupErr: errors.New("could not remove scratch folder /tmp/ebs-check-42, which holds restored files: permission denied"),
	}
	code, line := checkOutcome(res)
	if code != exitFailed {
		t.Fatalf("exit %d, want %d (line %q)", code, exitFailed, line)
	}
	if !strings.HasPrefix(line, "FAILED:") || !strings.Contains(line, "/tmp/ebs-check-42") || !strings.Contains(line, "everything came back") {
		t.Fatalf("line = %q, want FAILED naming the folder and saying the backup came back", line)
	}
}
