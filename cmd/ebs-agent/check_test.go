package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
)

func TestCheckCLIRejectsHooksAndExtraArgs(t *testing.T) {
	cases := [][]string{
		{"check", "-server", "host", "-datastore", "main", "-pre", "echo hi"},
		{"check", "-server", "host", "-datastore", "main", "-post", "echo bye"},
		{"check", "-server", "host"}, // missing -datastore
		{"check", "-datastore", "main"},
		{"check", "-server", "host", "-datastore", "main", "/unexpected/path"},
	}
	for _, args := range cases {
		var out, errout bytes.Buffer
		if code := run(args, &out, &errout); code != 2 {
			t.Errorf("%v: exit %d, want 2 (stdout=%q stderr=%q)", args, code, out.String(), errout.String())
		}
	}
}

func TestCheckOutcomeExitCodesAndPlainSummary(t *testing.T) {
	okRes := &agent.CheckResult{
		FilesChecked: 3, FilesTotal: 3, BytesChecked: 120,
		Duration: 25 * time.Millisecond, Outcome: agent.DryRunAllCameBack,
	}
	code, line := checkOutcome(okRes)
	if code != exitComplete || !strings.HasPrefix(line, "OK:") || !strings.Contains(line, "3/3 files") {
		t.Fatalf("ok: code=%d line=%q", code, line)
	}

	// Report failure on an otherwise good check still prints the result and exits 3.
	noReport := *okRes
	noReport.ReportErr = errors.New("server unreachable")
	code, line = checkOutcome(&noReport)
	if code != exitPartial || !strings.HasPrefix(line, "PARTIAL:") || !strings.Contains(line, "could not send") {
		t.Fatalf("report failure: code=%d line=%q", code, line)
	}

	// Left-off exits 3.
	leftOff := &agent.CheckResult{
		FilesChecked: 2, FilesTotal: 2, BytesChecked: 64,
		Duration: 10 * time.Millisecond, Outcome: agent.DryRunLeftOff,
		LeftOffCount: 1,
		Restore:      &agent.RestoreResult{LeftOff: map[string]int{agent.LeftPermissions: 1}},
	}
	code, line = checkOutcome(leftOff)
	if code != exitPartial || !strings.HasPrefix(line, "PARTIAL:") || !strings.Contains(line, "permissions") {
		t.Fatalf("left_off: code=%d line=%q", code, line)
	}

	// Failed exits 1 and names failed paths (even if reporting also failed).
	failed := &agent.CheckResult{
		FilesChecked: 2, FilesTotal: 3, BytesChecked: 50,
		Duration: 15 * time.Millisecond, Outcome: agent.DryRunFailed,
		FailedPaths: []string{"app/bad.bin"}, FailedCount: 1,
		ReportErr: errors.New("server unreachable"),
	}
	code, line = checkOutcome(failed)
	if code != exitFailed || !strings.HasPrefix(line, "FAILED:") || !strings.Contains(line, "app/bad.bin") {
		t.Fatalf("failed: code=%d line=%q", code, line)
	}
}
