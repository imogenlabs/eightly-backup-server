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
	snap := filepath.Join("host", "laptop", "2026-12-01T10:00:00Z")
	for unreadable, reported := range map[string]string{
		"vm":                       "vm",
		filepath.Join("ct", "200"): filepath.Join("ct", "200"),
		// A backup folder whose index.json cannot be checked is not taken for
		// an unfinished upload: its group is reported.
		snap: filepath.Join("host", "laptop"),
	} {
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
			if !errors.As(err, &partial) || partial.Path != filepath.Join(dir, reported) {
				t.Fatalf("an unreadable %s was not reported: %v", unreadable, err)
			}
			found := map[string]bool{}
			for _, g := range groups {
				found[g.BackupType+"/"+g.BackupID] = !g.LastBackup.IsZero()
			}
			if _, listed := found["vm/100"]; !listed && unreadable != "vm" {
				t.Fatalf("the readable groups were not listed: %+v", groups)
			}

			plain, err := ListContent(dir)
			if err != nil || len(plain) != len(groups) {
				t.Fatalf("ListContent changed: %d groups, %v", len(plain), err)
			}
		})
	}
}

// A backup seen as finished whose time then cannot be read leaves its group
// without a last backup time: the listing must say it is incomplete.
func TestABackupWhoseTimeCannotBeReadMakesTheListingIncomplete(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "vm", "100", "2026-12-01T10:00:00Z")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "index.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	statManifest = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	t.Cleanup(func() { statManifest = os.Stat })

	_, err := ListContentChecked(dir)
	var partial *IncompleteListing
	if !errors.As(err, &partial) || partial.Path != filepath.Join(dir, "vm", "100") {
		t.Fatalf("a backup whose time could not be read was not reported: %v", err)
	}
}
