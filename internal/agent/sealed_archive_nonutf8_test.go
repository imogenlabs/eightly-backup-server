package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestSealedArchive_NonUTF8FileNames(t *testing.T) {
	mode644 := uint32(0o644)

	t.Run("regular file caf\\xe9.txt round-trips exact bytes", func(t *testing.T) {
		const rawName = "docs/caf\xe9.txt"
		orig := &sealedArchive{
			Version:    1,
			GOOS:       "linux",
			BackupType: "host",
			BackupID:   "box",
			BackupTime: "2026-12-14T22:00:00Z",
			Pieces:     []sealedPiece{{ID: strings.Repeat("a", 64), Size: 5}},
			Files: []sealedFile{
				{Path: rawName, Size: 5, SHA256: sha256Hex("hello")},
			},
			Meta: sealedMeta{
				Header: metaHeader{V: metaVersion, OS: "linux"},
				Entries: []metaEntry{
					{Path: rawName, Kind: kindFile, Mode: &mode644},
				},
			},
		}

		raw, err := encodeSealedArchive(orig)
		if err != nil {
			t.Fatalf("encodeSealedArchive: %v", err)
		}
		// Caller's slice must not be mutated by wire encoding.
		if orig.Files[0].Path != rawName {
			t.Fatalf("encodeSealedArchive mutated caller's Files[0].Path to %q", orig.Files[0].Path)
		}
		// Wire JSON must encode the non-UTF-8 name in path_b, not path.
		var wire struct {
			Files []map[string]any `json:"files"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatalf("unmarshal wire JSON: %v", err)
		}
		if len(wire.Files) != 1 {
			t.Fatalf("wire files count = %d, want 1", len(wire.Files))
		}
		if _, hasPath := wire.Files[0]["path"]; hasPath {
			t.Fatalf("wire JSON unexpectedly set path for non-UTF-8 name: %s", raw)
		}
		gotB64, ok := wire.Files[0]["path_b"].(string)
		if !ok || gotB64 != base64.StdEncoding.EncodeToString([]byte(rawName)) {
			t.Fatalf("wire path_b = %v, want base64(%q)", wire.Files[0]["path_b"], rawName)
		}

		got, meta, err := decodeSealedArchive(raw, "host", "box", "2026-12-14T22:00:00Z")
		if err != nil {
			t.Fatalf("decodeSealedArchive: %v", err)
		}
		if len(got.Files) != 1 || got.Files[0].Path != rawName {
			t.Fatalf("decoded Files[0].Path = %q, want %q", got.Files[0].Path, rawName)
		}
		if _, ok := meta[rawName]; !ok {
			t.Fatalf("decoded meta missing %q", rawName)
		}
	})

	t.Run("two files a\\x80 and a\\x81 both survive and differ", func(t *testing.T) {
		const name1 = "a\x80"
		const name2 = "a\x81"
		orig := &sealedArchive{
			Version:    1,
			GOOS:       "linux",
			BackupType: "host",
			BackupID:   "box",
			BackupTime: "2026-12-14T22:00:00Z",
			Pieces:     []sealedPiece{{ID: strings.Repeat("b", 64), Size: 6}},
			Files: []sealedFile{
				{Path: name1, Size: 3, SHA256: sha256Hex("one")},
				{Path: name2, Size: 3, SHA256: sha256Hex("two")},
			},
			Meta: sealedMeta{
				Header: metaHeader{V: metaVersion, OS: "linux"},
				Entries: []metaEntry{
					{Path: name1, Kind: kindFile, Mode: &mode644},
					{Path: name2, Kind: kindFile, Mode: &mode644},
				},
			},
		}

		raw, err := encodeSealedArchive(orig)
		if err != nil {
			t.Fatalf("encodeSealedArchive: %v", err)
		}
		got, meta, err := decodeSealedArchive(raw, "host", "box", "2026-12-14T22:00:00Z")
		if err != nil {
			t.Fatalf("decodeSealedArchive: %v", err)
		}
		if len(got.Files) != 2 {
			t.Fatalf("decoded files = %d, want 2", len(got.Files))
		}
		if got.Files[0].Path != name1 || got.Files[1].Path != name2 {
			t.Fatalf("decoded paths = [%q, %q], want [%q, %q]", got.Files[0].Path, got.Files[1].Path, name1, name2)
		}
		if got.Files[0].Path == got.Files[1].Path {
			t.Fatal("decoded paths collided")
		}
		if _, ok := meta[name1]; !ok {
			t.Fatalf("meta missing %q", name1)
		}
		if _, ok := meta[name2]; !ok {
			t.Fatalf("meta missing %q", name2)
		}
	})

	t.Run("refuses entry with both or neither path and path_b", func(t *testing.T) {
		sha := sha256Hex("")
		makeRaw := func(fileObj string) []byte {
			return []byte(`{"version":1,"goos":"linux","backup_type":"host","backup_id":"box","backup_time":"2026-12-14T22:00:00Z","pieces":[],"files":[` + fileObj + `],"meta":{"header":{"v":1,"os":"linux"},"entries":[]}}`)
		}
		b64 := base64.StdEncoding.EncodeToString([]byte("a.txt"))
		cases := []struct {
			name string
			obj  string
		}{
			{"both path and path_b", `{"path":"a.txt","path_b":"` + b64 + `","size":0,"sha256":"` + sha + `"}`},
			{"path with empty path_b", `{"path":"a.txt","path_b":"","size":0,"sha256":"` + sha + `"}`},
			{"neither set", `{"size":0,"sha256":"` + sha + `"}`},
			{"empty path only", `{"path":"","size":0,"sha256":"` + sha + `"}`},
			{"empty path_b only", `{"path_b":"","size":0,"sha256":"` + sha + `"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := decodeSealedArchive(makeRaw(tc.obj), "host", "box", "2026-12-14T22:00:00Z")
				if err == nil {
					t.Fatalf("decodeSealedArchive accepted %s", tc.name)
				}
			})
		}
	})
}

func TestSealedBackupThenRestore_NonUTF8FileName(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("non-UTF-8 filename backup/restore test runs on Linux and macOS")
	}

	src := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{
		"caf\xe9.txt": []byte("latin-1 cafe"),
		"a\x80":       []byte("first raw byte"),
		"a\x81":       []byte("second raw byte"),
	}
	for name, body := range want {
		if err := os.WriteFile(filepath.Join(src, name), body, 0o644); err != nil {
			t.Skipf("filesystem refused non-UTF-8 filename %q: %v", name, err)
		}
	}

	const password = "non-utf8-roundtrip-password"
	cfgFile, pwFile, _ := setupSealForTest(t, password)
	srv, bcfg := newFakeSealedServer(t)
	bcfg.SealConfigFile = cfgFile
	bcfg.SealPasswordFile = pwFile
	bcfg.Paths = []string{src}

	if _, err := Backup(bcfg, nil); err != nil {
		t.Fatalf("sealed backup: %v", err)
	}
	sess := srv.lastSession()
	if sess == nil || !sess.Finished || sess.PathFormat != chunkfmt.PathFormatSealedStream {
		t.Fatalf("sealed session not finished as format 4: %+v", sess)
	}

	bt, err := time.Parse(time.RFC3339, sess.BackupTime)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &chunkfmt.Manifest{BackupType: "host", BackupID: sess.BackupID, BackupTime: bt, PathFormat: chunkfmt.PathFormatSealedStream}
	for name, data := range sess.Files {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, chunkfmt.ManifestFile{
			Filename: name,
			Size:     int64(len(data)),
			CSum:     hex.EncodeToString(sum[:]),
		})
	}
	fx := &sealedFixture{
		datastore:  bcfg.Datastore,
		backupType: "host",
		backupID:   sess.BackupID,
		backupTime: sess.BackupTime,
		manifest:   manifest,
		files:      sess.Files,
		chunks:     srv.chunks,
		pieceHits:  map[string]int{},
	}

	rcfg, _ := fx.serve(t)
	rcfg.SealPasswordFile = pwFile
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := RestoreWithOptions(rcfg, RestoreOptions{Dest: dest}, nil); err != nil {
		t.Fatalf("sealed restore: %v", err)
	}

	restoredDir := filepath.Join(dest, "data")
	entries, err := os.ReadDir(restoredDir)
	if err != nil {
		t.Fatalf("ReadDir restored: %v", err)
	}
	gotNames := map[string]bool{}
	for _, e := range entries {
		gotNames[e.Name()] = true
	}
	for name, body := range want {
		if !gotNames[name] {
			t.Fatalf("restored directory missing exact filename %q (got %v)", name, gotNames)
		}
		got, err := os.ReadFile(filepath.Join(restoredDir, name))
		if err != nil {
			t.Fatalf("read restored %q: %v", name, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("restored %q content = %q, want %q", name, got, body)
		}
	}
}
