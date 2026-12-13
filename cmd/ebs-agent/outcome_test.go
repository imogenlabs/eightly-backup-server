package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
)

// The exit code and last line follow what the restore left off, on every
// system the agent runs on.
func TestRestoreOutcomeAndReport(t *testing.T) {
	complete := &agent.RestoreResult{Files: 2, Folders: 1}
	partial := &agent.RestoreResult{Files: 2, Folders: 1,
		LeftOff:      map[string]int{agent.LeftWinSecurity: 2, agent.LeftHardLinks: 1},
		LeftOffPaths: map[string][]string{agent.LeftWinSecurity: {"a", "b"}, agent.LeftHardLinks: {"c"}},
		BackupID:     "pc", BackupTime: "2026-12-13T00:00:00Z"}
	for _, c := range []struct {
		res    *agent.RestoreResult
		strict bool
		code   int
		words  []string
	}{
		{complete, false, 0, []string{"OK:", "everything came back"}},
		{complete, true, 0, []string{"OK:", "everything came back"}},
		{partial, false, 3, []string{"PARTIAL:", "left off", "Windows owners and access lists (2 items)", "hard links restored as separate files (1 item)"}},
		{partial, true, 1, []string{"FAILED (-strict):", "left off", "Windows owners and access lists (2 items)"}},
	} {
		code, line := restoreOutcome(c.res, "D", c.strict)
		if code != c.code {
			t.Errorf("strict=%v: exit %d, want %d (%s)", c.strict, code, c.code, line)
		}
		for _, w := range c.words {
			if !strings.Contains(line, w) {
				t.Errorf("strict=%v: %q lacks %q", c.strict, line, w)
			}
		}
	}

	who := backupIdentity{Server: "s", Datastore: "main", ID: "pc"}
	for _, c := range []struct {
		res     *agent.RestoreResult
		err     error
		strict  bool
		outcome string
	}{
		{complete, nil, false, "complete"},
		{partial, nil, false, "partial"},
		{partial, nil, true, "failed"},
		{nil, errors.New("no snapshots"), false, "failed"},
	} {
		var buf bytes.Buffer
		writeReport(&buf, c.res, c.err, 0, c.strict, "D", who)
		var got map[string]any
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatalf("not JSON: %v: %s", err, buf.String())
		}
		if got["outcome"] != c.outcome {
			t.Errorf("outcome %v, want %s: %s", got["outcome"], c.outcome, buf.String())
		}
		b, _ := got["backup"].(map[string]any)
		if b["datastore"] != "main" || b["id"] != "pc" {
			t.Errorf("backup identity: %v", b)
		}
		if _, ok := got["left_off"].(map[string]any); !ok {
			t.Errorf("left_off is not an object: %s", buf.String())
		}
	}
}

// A -json restore that fails still prints one result: with what was written
// before it failed, and also when the key file cannot be read.
func TestFailedRestoreStillReports(t *testing.T) {
	part := &agent.RestoreResult{Files: 3, BytesWritten: 9, LeftOff: map[string]int{agent.LeftOwners: 1}, LeftOffPaths: map[string][]string{agent.LeftOwners: {"x"}}}
	var buf bytes.Buffer
	if err := writeReport(&buf, part, errors.New("server went away"), 1, false, "D", backupIdentity{}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Outcome string         `json:"outcome"`
		Files   int            `json:"files"`
		LeftOff map[string]int `json:"left_off"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil || got.Outcome != "failed" || got.Files != 3 || got.LeftOff[agent.LeftOwners] != 1 {
		t.Fatalf("failed report lost what was done: %v %s", err, buf.String())
	}

	var out, errout bytes.Buffer
	code := run([]string{"restore", "-server", "example.invalid", "-datastore", "main", "-dest", t.TempDir(), "-keyfile", "no-such-key-file", "-json"}, &out, &errout)
	var r struct {
		Outcome string `json:"outcome"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || code != 1 || r.Outcome != "failed" || !strings.Contains(r.Error, "keyfile") {
		t.Fatalf("unreadable key file with -json: exit %d, stdout %q (%v), stderr %q", code, out.String(), err, errout.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// A result that cannot be written is an error, not silence.
func TestReportWriteErrorIsReturned(t *testing.T) {
	if err := writeReport(failWriter{}, &agent.RestoreResult{}, nil, 0, false, "D", backupIdentity{}); err == nil {
		t.Fatal("a failed write was not reported")
	}
}
