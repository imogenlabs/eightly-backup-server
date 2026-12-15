package main

import (
	"bytes"
	"strings"
	"testing"
)

// Finding #7: escapeListPath must escape ANSI escape sequences, C0/DEL/C1
// control characters, Unicode bidi overrides, and raw invalid UTF-8 bytes.
func TestEscapeListPath_EscapesTerminalControlAndBidiChars(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "docs/report.txt", "docs/report.txt"},
		{"standard escapes", "a\\b\nc\rd\te", `a\\b\nc\rd\te`},
		{"OSC 52 clipboard injection", "docs/\x1b]52;c;YWJj\x07", `docs/\x1b]52;c;YWJj\x07`},
		{"CSI line spoof and BS", "docs/\x1b[2K\x08\x7f", `docs/\x1b[2K\x08\x7f`},
		{"C1 8-bit CSI", "docs/\u009b2K", `docs/\u009b2K`},
		{"bidi RLO and LRI", "docs/\u202etxt.exe\u2066", `docs/\u202etxt.exe\u2066`},
		{"raw invalid UTF-8 byte", "docs/\xffname", `docs/\xffname`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := escapeListPath(tc.in)
			if got != tc.want {
				t.Fatalf("escapeListPath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Finding #22 (CLI part): usage() must document [-path PATH] for restore, and
// non-restore commands must reject -path with exit code 2.
func TestCLI_PathFlagUsageAndRejectionOnNonRestore(t *testing.T) {
	t.Run("usage documents -path for restore", func(t *testing.T) {
		var buf bytes.Buffer
		usage(&buf)
		if !strings.Contains(buf.String(), "[-path PATH]") {
			t.Fatalf("usage() missing [-path PATH]:\n%s", buf.String())
		}
	})

	for _, mode := range []string{"list", "check", "backup"} {
		t.Run(mode+" rejects -path with exit 2", func(t *testing.T) {
			var out, errBuf bytes.Buffer
			args := []string{mode, "-server", "127.0.0.1", "-datastore", "main", "-path", "docs"}
			if mode == "backup" {
				args = append(args, t.TempDir())
			}
			code := runWithInput(args, nil, &out, &errBuf)
			if code != 2 {
				t.Fatalf("%s -path exited %d, want 2 (stderr=%q)", mode, code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "-path") {
				t.Fatalf("%s -path stderr = %q, want mention of -path", mode, errBuf.String())
			}
		})
	}
}
