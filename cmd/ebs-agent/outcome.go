package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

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
