package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
)

// Exit codes of a restore. 2 is a command line that could not be used, as for
// every command of the agent.
const (
	exitComplete = 0 // everything came back
	exitFailed   = 1 // the restore failed, or -strict and something was left off
	exitPartial  = 3 // the restore finished, and something was left off
)

// leftOffWords names each kind of thing left off, as the last line says it.
var leftOffWords = map[string]string{
	agent.LeftOwners:      "owners",
	agent.LeftPermissions: "permissions",
	agent.LeftAccessLists: "access lists",
	agent.LeftWinSecurity: "Windows owners and access lists",
	agent.LeftWinAttrs:    "Windows attributes and creation times",
	agent.LeftAttributes:  "extended attributes",
	agent.LeftHardLinks:   "hard links restored as separate files",
	agent.LeftSymlinks:    "symbolic links skipped",
	agent.LeftReadOnly:    "read-only not put back",
}

// leftOffSummary is "permissions of 3 items, owners of 1 item".
func leftOffSummary(res *agent.RestoreResult) string {
	var parts []string
	for _, k := range res.LeftOffKinds() {
		n := res.LeftOff[k]
		item := "items"
		if n == 1 {
			item = "item"
		}
		w := leftOffWords[k]
		if w == "" {
			w = k
		}
		parts = append(parts, fmt.Sprintf("%s (%d %s)", w, n, item))
	}
	return strings.Join(parts, ", ")
}

// restoreOutcome is the exit code and last line of a restore that finished.
func restoreOutcome(res *agent.RestoreResult, dest string, strict bool) (int, string) {
	done := fmt.Sprintf("restored %d files, %d links, %d folders, %d bytes to %s", res.Files, res.Links, res.Folders, res.BytesWritten, dest)
	if res.LeftOffTotal() == 0 {
		return exitComplete, "OK: " + done + "; everything came back"
	}
	if strict {
		return exitFailed, "FAILED (-strict): " + done + ", but left off: " + leftOffSummary(res)
	}
	return exitPartial, "PARTIAL: " + done + ", but left off: " + leftOffSummary(res)
}

// checkOutcome returns the exit code and plain one-line result for ebs-agent check.
// Exit codes match docs/agent.md: 0 everything came back, 3 finished with
// something left off or could not report to the server, 1 failed.
func checkOutcome(res *agent.CheckResult) (int, string) {
	dur := res.Duration.Round(time.Millisecond)
	stats := fmt.Sprintf("checked %d/%d files, %d bytes in %s", res.FilesChecked, res.FilesTotal, res.BytesChecked, dur)
	keptNote := ""
	if res.Kept && res.ScratchDir != "" {
		keptNote = fmt.Sprintf(" (kept scratch folder: %s)", res.ScratchDir)
	}
	reportNote := ""
	if res.ReportErr != nil {
		reportNote = "; could not send check report to server"
	}
	if res.CleanupErr != nil {
		// The restored files are still on disk: never report that as success.
		what := "everything came back"
		if res.Outcome != agent.DryRunAllCameBack {
			what = "the check did not pass"
		}
		return exitFailed, "FAILED: " + stats + "; " + what + ", but " + res.CleanupErr.Error() + "; remove it by hand" + reportNote
	}

	switch res.Outcome {
	case agent.DryRunFailed:
		detail := ""
		if len(res.FailedPaths) > 0 {
			const maxShown = 10
			shown := res.FailedPaths
			more := ""
			if len(shown) > maxShown {
				more = fmt.Sprintf(" (+%d more)", len(shown)-maxShown)
				shown = shown[:maxShown]
			}
			detail = fmt.Sprintf("; %d failed: %s%s", res.FailedCount, strings.Join(shown, ", "), more)
		} else if res.Summary != "" {
			detail = "; " + res.Summary
		}
		return exitFailed, "FAILED: " + stats + detail + reportNote + keptNote
	case agent.DryRunLeftOff:
		what := "some details"
		if res.Restore != nil && res.Restore.LeftOffTotal() > 0 {
			what = leftOffSummary(res.Restore)
		}
		return exitPartial, "PARTIAL: " + stats + "; left off: " + what + reportNote + keptNote
	default:
		if res.ReportErr != nil {
			return exitPartial, "PARTIAL: " + stats + "; everything came back" + reportNote + keptNote
		}
		return exitComplete, "OK: " + stats + "; everything came back" + keptNote
	}
}

// restoreReport is the one object -json prints on stdout.
type restoreReport struct {
	Outcome      string              `json:"outcome"` // complete, partial or failed
	ExitCode     int                 `json:"exit_code"`
	Strict       bool                `json:"strict"`
	Error        string              `json:"error,omitempty"`
	Dest         string              `json:"dest"`
	Files        int                 `json:"files"`
	Links        int                 `json:"links"`
	Folders      int                 `json:"folders"`
	BytesWritten int64               `json:"bytes_written"`
	LeftOff      map[string]int      `json:"left_off"`
	LeftOffPaths map[string][]string `json:"left_off_paths"`
	PathsMax     int                 `json:"left_off_paths_max"`
	Agent        string              `json:"agent_version"`
	Backup       backupIdentity      `json:"backup"`
}

type backupIdentity struct {
	Server    string `json:"server"`
	Datastore string `json:"datastore"`
	ID        string `json:"id"`
	Time      string `json:"time,omitempty"`
}

// writeReport prints the -json result. res is what the restore did, also when
// it failed part-way (nil if it failed before writing anything).
func writeReport(w io.Writer, res *agent.RestoreResult, rerr error, code int, strict bool, dest string, who backupIdentity) error {
	r := restoreReport{
		ExitCode: code, Strict: strict, Dest: dest, Agent: buildVersion, Backup: who,
		LeftOff: map[string]int{}, LeftOffPaths: map[string][]string{}, PathsMax: agent.MaxLeftOffPaths,
	}
	switch {
	case rerr != nil:
		r.Outcome, r.Error = "failed", rerr.Error()
	case res.LeftOffTotal() == 0:
		r.Outcome = "complete"
	case strict:
		r.Outcome = "failed"
	default:
		r.Outcome = "partial"
	}
	if res != nil {
		r.Files, r.Links, r.Folders, r.BytesWritten = res.Files, res.Links, res.Folders, res.BytesWritten
		if res.LeftOff != nil {
			r.LeftOff, r.LeftOffPaths = res.LeftOff, res.LeftOffPaths
		}
		if res.BackupID != "" {
			r.Backup.ID = res.BackupID
		}
		r.Backup.Time = res.BackupTime
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
