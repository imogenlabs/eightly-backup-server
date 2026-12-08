package datastore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A backup folder that cannot be read makes ListContentChecked say so, beside
// the groups it could list; ListContent still lists what it can, as before.
func TestAnUnreadableFolderMakesTheListingIncomplete(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	for _, unreadable := range []string{"vm", filepath.Join("ct", "200")} {
		t.Run(unreadable, func(t *testing.T) {
			dir := t.TempDir()
			for _, g := range []string{"vm/100", "ct/200", "host/laptop"} {
				snap := filepath.Join(dir, g, "2026-12-01T10:00:00Z")
				if err := os.MkdirAll(snap, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(snap, "index.json"), []byte("{}"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			locked := filepath.Join(dir, unreadable)
			if err := os.Chmod(locked, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(locked, 0o755) })

			groups, err := ListContentChecked(dir)
			var partial *IncompleteListing
			if !errors.As(err, &partial) || partial.Path != locked {
				t.Fatalf("an unreadable %s was not reported: %v", unreadable, err)
			}
			found := map[string]bool{}
			for _, g := range groups {
				found[g.BackupType+"/"+g.BackupID] = !g.LastBackup.IsZero()
			}
			if !found["host/laptop"] {
				t.Fatalf("the readable groups were not listed: %+v", groups)
			}

			plain, err := ListContent(dir)
			if err != nil || len(plain) != len(groups) {
				t.Fatalf("ListContent changed: %d groups, %v", len(plain), err)
			}
		})
	}
}
