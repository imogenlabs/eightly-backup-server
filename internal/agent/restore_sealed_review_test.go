package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func TestSealedRestore_PathFilterOmitsUnrelatedNoAttrs(t *testing.T) {
	pw := "noattrs-filter-password-1"
	var salt [32]byte
	salt[0] = 17
	k, err := chunkfmt.DeriveSealKey(pw, salt[:], 600_000)
	if err != nil {
		t.Fatal(err)
	}
	f1 := []byte("volume data")
	f2 := []byte("unrelated report")
	stream := append(append([]byte(nil), f1...), f2...)
	pid, sealedBytes, err := chunkfmt.SealPiece(k, stream)
	if err != nil {
		t.Fatal(err)
	}
	h1 := sha256.Sum256(f1)
	h2 := sha256.Sum256(f2)
	m755 := uint32(0o755)
	m644 := uint32(0o644)
	arch := &sealedArchive{
		Version: 1, GOOS: "linux", BackupType: "host", BackupID: "vault", BackupTime: "2026-06-01T10:00:00Z",
		Pieces: []sealedPiece{{ID: pid, Size: int64(len(stream))}},
		Files: []sealedFile{
			{Path: "volume/db/data.bin", Size: int64(len(f1)), SHA256: hex.EncodeToString(h1[:])},
			{Path: "dirB/report.txt", Size: int64(len(f2)), SHA256: hex.EncodeToString(h2[:])},
		},
		Meta: sealedMeta{
			Header: metaHeader{
				V:       metaVersion,
				OS:      "linux",
				NoAttrs: []string{"volume/db"},
			},
			Entries: []metaEntry{
				{Path: "volume", Kind: kindDir, Mode: &m755},
				{Path: "volume/db", Kind: kindDir, Mode: &m755},
				{Path: "volume/db/data.bin", Kind: kindFile, Mode: &m644},
				{Path: "dirB", Kind: kindDir, Mode: &m755},
				{Path: "dirB/report.txt", Kind: kindFile, Mode: &m644},
			},
		},
	}
	fix := finishSealedFixture(t, k, salt, pw, "vault", "2026-06-01T10:00:00Z", arch, map[string][]byte{pid: sealedBytes}, map[string]int64{pid: int64(len(sealedBytes))})
	cfg, _ := fix.serve(t)
	cfg.SealPasswordFile = writePasswordFile(t, fix.password)

	var logs []string
	dest := filepath.Join(t.TempDir(), "out")
	if _, err := RestoreWithOptions(cfg, RestoreOptions{Dest: dest, Paths: []string{"dirB/report.txt"}}, func(s string) {
		logs = append(logs, s)
	}); err != nil {
		t.Fatalf("RestoreWithOptions: %v", err)
	}
	for _, line := range logs {
		if strings.Contains(line, "volume/db") {
			t.Fatalf("filtered restore logged unrelated NoAttrs entry: %q", line)
		}
	}
}

func TestFilterSealedRestore_SkippedLinksAndNoAttrs(t *testing.T) {
	m755 := uint32(0o755)
	m644 := uint32(0o644)
	allFiles := []restoreFile{
		{rel: "dirB/report.txt"},
		{rel: "volume/db/data.bin"},
	}
	allMeta := map[string]metaEntry{
		"dirB":               {Path: "dirB", Kind: kindDir, Mode: &m755},
		"dirB/report.txt":    {Path: "dirB/report.txt", Kind: kindFile, Mode: &m644},
		"volume":             {Path: "volume", Kind: kindDir, Mode: &m755},
		"volume/db":          {Path: "volume/db", Kind: kindDir, Mode: &m755},
		"volume/db/data.bin": {Path: "volume/db/data.bin", Kind: kindFile, Mode: &m644},
	}
	fullPlan, err := planRestore(allFiles, allMeta, true)
	if err != nil {
		t.Fatal(err)
	}
	origHdr := metaHeader{
		V:                metaVersion,
		OS:               "linux",
		NoAttrs:          []string{"volume/db"},
		SkippedLinks:     2,
		SkippedLinkPaths: []string{"dirA/foo:bar", "dirC/link-only"},
	}

	t.Run("unrelated path drops skipped links and no-attrs without mutating original header", func(t *testing.T) {
		files, _, hdr, err := filterSealedRestore(allFiles, allMeta, origHdr, fullPlan, []string{"dirB/report.txt"})
		if err != nil {
			t.Fatalf("filterSealedRestore: %v", err)
		}
		if len(files) != 1 || files[0].rel != "dirB/report.txt" {
			t.Fatalf("files = %+v, want [dirB/report.txt]", files)
		}
		if hdr.SkippedLinks != 0 || len(hdr.SkippedLinkPaths) != 0 {
			t.Fatalf("expected 0 skipped links, got count=%d paths=%v", hdr.SkippedLinks, hdr.SkippedLinkPaths)
		}
		if len(hdr.NoAttrs) != 0 {
			t.Fatalf("expected empty NoAttrs, got %v", hdr.NoAttrs)
		}
		if origHdr.SkippedLinks != 2 || len(origHdr.SkippedLinkPaths) != 2 || len(origHdr.NoAttrs) != 1 {
			t.Fatalf("original header was mutated: %+v", origHdr)
		}
	})

	t.Run("path naming a skipped link directly counts as matched and keeps it", func(t *testing.T) {
		files, _, hdr, err := filterSealedRestore(allFiles, allMeta, origHdr, fullPlan, []string{"dirC/link-only"})
		if err != nil {
			t.Fatalf("filterSealedRestore(skipped link): %v", err)
		}
		if len(files) != 0 {
			t.Fatalf("expected 0 regular files, got %+v", files)
		}
		if hdr.SkippedLinks != 1 || len(hdr.SkippedLinkPaths) != 1 || hdr.SkippedLinkPaths[0] != "dirC/link-only" {
			t.Fatalf("expected dirC/link-only kept, got count=%d paths=%v", hdr.SkippedLinks, hdr.SkippedLinkPaths)
		}
	})

	t.Run("path naming folder of skipped link with colon counts as matched and keeps it", func(t *testing.T) {
		files, _, hdr, err := filterSealedRestore(allFiles, allMeta, origHdr, fullPlan, []string{"dirA"})
		if err != nil {
			t.Fatalf("filterSealedRestore(dirA): %v", err)
		}
		if len(files) != 0 {
			t.Fatalf("expected 0 regular files, got %+v", files)
		}
		if hdr.SkippedLinks != 1 || len(hdr.SkippedLinkPaths) != 1 || hdr.SkippedLinkPaths[0] != "dirA/foo:bar" {
			t.Fatalf("expected dirA/foo:bar kept, got count=%d paths=%v", hdr.SkippedLinks, hdr.SkippedLinkPaths)
		}
	})

	t.Run("path inside no-attrs volume preserves that no-attrs entry", func(t *testing.T) {
		_, _, hdr, err := filterSealedRestore(allFiles, allMeta, origHdr, fullPlan, []string{"volume/db/data.bin"})
		if err != nil {
			t.Fatalf("filterSealedRestore(volume file): %v", err)
		}
		if len(hdr.NoAttrs) != 1 || hdr.NoAttrs[0] != "volume/db" {
			t.Fatalf("expected NoAttrs=[volume/db], got %v", hdr.NoAttrs)
		}
		if hdr.SkippedLinks != 0 {
			t.Fatalf("expected 0 skipped links, got %d", hdr.SkippedLinks)
		}
	})
}
