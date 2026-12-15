package datastore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestListContentMarksSealedBackupAndReportsSize(t *testing.T) {
	root := t.TempDir()
	sealedAt := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	plainAt := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)

	// Sealed backup group (path_format 3).
	sealedSnap := filepath.Join(root, "host", "vault", "2026-12-05T15:00:00Z")
	if err := os.MkdirAll(sealedSnap, 0o755); err != nil {
		t.Fatal(err)
	}
	writeDidx(t, filepath.Join(sealedSnap, chunkfmt.SealIndexFile), 1024, 4096)
	if err := os.WriteFile(filepath.Join(sealedSnap, "seal.blob"), []byte(`{"format":"ebs-sealed-v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sealedSnap, "seal-archive-0001.blob"), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	sm, err := chunkfmt.BuildManifest(sealedSnap, "host", "vault", sealedAt, 2)
	if err != nil {
		t.Fatal(err)
	}
	sm.PathFormat = 3
	if err := chunkfmt.WriteManifest(sealedSnap, sm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(sealedSnap, "index.json"), sealedAt, sealedAt); err != nil {
		t.Fatal(err)
	}

	// Unsealed backup group (path_format 2).
	plainSnap := filepath.Join(root, "host", "laptop", "2026-12-05T16:00:00Z")
	if err := os.MkdirAll(plainSnap, 0o755); err != nil {
		t.Fatal(err)
	}
	writeDidx(t, filepath.Join(plainSnap, "notes.txt.didx"), 2048)
	pm, err := chunkfmt.BuildManifest(plainSnap, "host", "laptop", plainAt, 1)
	if err != nil {
		t.Fatal(err)
	}
	pm.PathFormat = chunkfmt.PathFormatEscaped
	if err := chunkfmt.WriteManifest(plainSnap, pm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(plainSnap, "index.json"), plainAt, plainAt); err != nil {
		t.Fatal(err)
	}

	groups, err := ListContent(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}

	byID := map[string]BackupGroup{}
	for _, g := range groups {
		byID[g.BackupID] = g
	}

	vault := byID["vault"]
	if !vault.Sealed {
		t.Error("sealed backup group must have Sealed=true")
	}
	if vault.Size != 4096 {
		t.Errorf("vault Size = %d, want 4096", vault.Size)
	}
	if !vault.LastBackup.Equal(sealedAt) {
		t.Errorf("vault LastBackup = %v, want %v", vault.LastBackup, sealedAt)
	}
	raw, err := json.Marshal(vault)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"sealed":true`) {
		t.Errorf("sealed group JSON missing sealed:true: %s", raw)
	}
	if strings.Contains(string(raw), chunkfmt.SealIndexFile) || strings.Contains(string(raw), chunkfmt.SealHeaderFile) {
		t.Errorf("sealed group JSON leaked internal filenames: %s", raw)
	}

	laptop := byID["laptop"]
	if laptop.Sealed {
		t.Error("unsealed backup group must have Sealed=false")
	}
	if laptop.Size != 2048 {
		t.Errorf("laptop Size = %d, want 2048", laptop.Size)
	}
}
