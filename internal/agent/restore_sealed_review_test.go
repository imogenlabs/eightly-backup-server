package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestSealedRestore_RefusesEmptyCSumAndSizeMismatch(t *testing.T) {
	spec := fixtureTreeSpec{
		dirs: map[string]uint32{"docs": 0o755},
		files: []fixtureFileSpec{
			{path: "docs/note.txt", content: []byte("sealed content"), mode: 0o644},
		},
	}

	targets := []string{
		chunkfmt.SealHeaderFile,
		chunkfmt.SealArchivePartName(1),
		chunkfmt.SealIndexFile,
	}

	for _, target := range targets {
		t.Run("empty CSum on "+target, func(t *testing.T) {
			fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "csum-fail-closed-password", spec, 32)
			found := false
			for i := range fix.manifest.Files {
				if fix.manifest.Files[i].Filename == target {
					fix.manifest.Files[i].CSum = ""
					found = true
				}
			}
			if !found {
				t.Fatalf("fixture manifest missing %s", target)
			}
			raw, err := json.MarshalIndent(fix.manifest, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			fix.rawIndex = raw
			fix.files["index.json"] = raw

			cfg, _ := fix.serve(t)
			cfg.SealPasswordFile = writePasswordFile(t, fix.password)

			dest := filepath.Join(t.TempDir(), "out")
			if _, err := RestoreWithOptions(cfg, RestoreOptions{Dest: dest}, nil); err == nil {
				t.Fatalf("RestoreWithOptions succeeded despite empty CSum on %s", target)
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatalf("dest %s should not be created when %s has empty CSum", dest, target)
			}

			if _, err := Check(cfg, CheckOptions{Scratch: t.TempDir()}, nil); err == nil {
				t.Fatalf("Check succeeded despite empty CSum on %s", target)
			}
		})
	}

	t.Run("size mismatch on "+chunkfmt.SealIndexFile, func(t *testing.T) {
		fix := buildSealedFixture(t, "vault", "2026-06-01T10:00:00Z", "size-fail-closed-password", spec, 32)
		for i := range fix.manifest.Files {
			if fix.manifest.Files[i].Filename == chunkfmt.SealIndexFile {
				fix.manifest.Files[i].Size += 1
			}
		}
		raw, err := json.MarshalIndent(fix.manifest, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		fix.rawIndex = raw
		fix.files["index.json"] = raw

		cfg, _ := fix.serve(t)
		cfg.SealPasswordFile = writePasswordFile(t, fix.password)

		dest := filepath.Join(t.TempDir(), "out")
		if _, err := RestoreWithOptions(cfg, RestoreOptions{Dest: dest}, nil); err == nil {
			t.Fatalf("RestoreWithOptions succeeded despite size mismatch on %s", chunkfmt.SealIndexFile)
		}
	})
}
