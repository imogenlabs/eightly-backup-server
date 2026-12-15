//go:build windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunHooks_Windows(t *testing.T) {
	noopLog := func(string, ...interface{}) {}

	t.Run("quoted path with spaces creates marker", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "hook folder with spaces")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, "marker ran")
		hook := fmt.Sprintf(`type nul > "%s"`, marker)
		if err := runHooks("pre", []string{hook}, noopLog); err != nil {
			t.Fatalf("runHooks(%q) failed: %v", hook, err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("hook did not create marker %q: %v", marker, err)
		}
	})

	t.Run("multiple quoted paths with spaces", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "copy dir with spaces")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(dir, "src file.txt")
		dst := filepath.Join(dir, "dst file.txt")
		if err := os.WriteFile(src, []byte("hook-body"), 0o644); err != nil {
			t.Fatal(err)
		}
		hook := fmt.Sprintf(`copy /y "%s" "%s"`, src, dst)
		if err := runHooks("pre", []string{hook}, noopLog); err != nil {
			t.Fatalf("runHooks(%q) failed: %v", hook, err)
		}
		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("hook did not create %q: %v", dst, err)
		}
		if string(got) != "hook-body" {
			t.Fatalf("copied content = %q, want %q", string(got), "hook-body")
		}
	})

	t.Run("hook with no quotes works", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		const hook = "type nul > unquoted-marker"
		if err := runHooks("pre", []string{hook}, noopLog); err != nil {
			t.Fatalf("runHooks(%q) failed: %v", hook, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "unquoted-marker")); err != nil {
			t.Fatalf("unquoted hook did not create marker: %v", err)
		}
	})

	t.Run("failing hook returns error and output", func(t *testing.T) {
		const hook = "echo hook-boom & exit 7"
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

func TestHookCommand_WindowsCmdLine(t *testing.T) {
	const hook = `type nul > "C:\some folder\marker ran"`
	cmd := hookCommand(hook)
	if cmd.SysProcAttr == nil {
		t.Fatal("SysProcAttr is nil, want CmdLine set")
	}
	want := `cmd /S /C "` + hook + `"`
	if cmd.SysProcAttr.CmdLine != want {
		t.Fatalf("CmdLine = %q, want %q", cmd.SysProcAttr.CmdLine, want)
	}
}
