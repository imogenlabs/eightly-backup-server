//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunHooks_Unix(t *testing.T) {
	noopLog := func(string, ...interface{}) {}

	t.Run("quoted path with spaces creates marker", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "hook folder with spaces")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, "marker ran")
		hook := "touch '" + strings.ReplaceAll(marker, "'", `'\''`) + "'"
		if err := runHooks("pre", []string{hook}, noopLog); err != nil {
			t.Fatalf("runHooks(%q) failed: %v", hook, err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("hook did not create marker %q: %v", marker, err)
		}
	})

	t.Run("hook with no quotes works", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		const hook = "touch unquoted-marker"
		if err := runHooks("pre", []string{hook}, noopLog); err != nil {
			t.Fatalf("runHooks(%q) failed: %v", hook, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "unquoted-marker")); err != nil {
			t.Fatalf("unquoted hook did not create marker: %v", err)
		}
	})

	t.Run("failing hook returns error and output", func(t *testing.T) {
		const hook = "echo hook-boom; exit 7"
		err := runHooks("post", []string{hook}, noopLog)
		if err == nil {
			t.Fatalf("runHooks(%q) succeeded, want error", hook)
		}
		msg := err.Error()
		for _, want := range []string{"post-hook", "hook-boom", "exit status 7"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("runHooks(%q) error = %q, want substring %q", hook, msg, want)
			}
		}
	})
}

func TestHookCommand_Unix(t *testing.T) {
	const hook = `echo "hello world"`
	cmd := hookCommand(hook)
	if len(cmd.Args) != 3 || cmd.Args[0] != "sh" || cmd.Args[1] != "-c" || cmd.Args[2] != hook {
		t.Fatalf("Args = %q, want [sh -c %q]", cmd.Args, hook)
	}
}
