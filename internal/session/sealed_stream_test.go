package session

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestSealedStream_NameValidationAndUnlimitedParts(t *testing.T) {
	for _, name := range []string{
		"seal.blob",
		"seal-archive-0001.blob",
		"seal-archive-1001.blob",
		"seal-archive-9999.blob",
		"seal-archive-10000.blob",
	} {
		if !ValidSealedBlobName(name) {
			t.Errorf("ValidSealedBlobName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		chunkfmt.SealIndexFile,
		`seal\pieces-0001.didx`,
		`seal\pieces-1001.didx`,
		`seal\pieces-10000.didx`,
	} {
		if !ValidSealedIndexName(name) {
			t.Errorf("ValidSealedIndexName(%q) = false, want true", name)
		}
	}
	for _, bad := range []string{
		`seal\pieces-0000.didx`,
		`seal\pieces-00001.didx`,
		`seal\pieces-1.didx`,
		"seal-archive-00001.blob",
	} {
		if ValidSealedBlobName(bad) || ValidSealedIndexName(bad) {
			t.Errorf("unexpectedly accepted %q", bad)
		}
	}
}

func TestSession_FinishSealedStream_Format4(t *testing.T) {
	bt := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("valid format-4 multi-part archive and split piece index succeeds", func(t *testing.T) {
		sm, _ := testSessionManager(t)
		s, err := sm.Create("teststore", "host", "nas", bt)
		if err != nil {
			t.Fatal(err)
		}
		s.PathFormat = PathFormatSealedStream

		writeFile(t, filepath.Join(s.SnapDir, SealedHeaderFile), makeValidSealHeaderJSON(t, 2))
		writeFile(t, filepath.Join(s.SnapDir, "seal-archive-0001.blob"), []byte("p1"))
		writeFile(t, filepath.Join(s.SnapDir, "seal-archive-0002.blob"), []byte("p2"))
		writeFile(t, filepath.Join(s.SnapDir, chunkfmt.SealIndexPartName(1)), []byte("d1"))
		writeFile(t, filepath.Join(s.SnapDir, chunkfmt.SealIndexPartName(2)), []byte("d2"))

		m, err := sm.Finish(s.ID)
		if err != nil {
			t.Fatalf("Finish format-4: %v", err)
		}
		if m.PathFormat != PathFormatSealedStream {
			t.Fatalf("PathFormat = %d, want %d", m.PathFormat, PathFormatSealedStream)
		}
		if len(m.Files) != 5 {
			t.Fatalf("manifest files = %d, want 5", len(m.Files))
		}
	})

	cases := []struct {
		name  string
		files map[string][]byte
	}{
		{
			name: "missing piece index parts",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 1),
				"seal-archive-0001.blob": []byte("p1"),
			},
		},
		{
			name: "gap in piece index parts",
			files: map[string][]byte{
				SealedHeaderFile:              makeValidSealHeaderJSON(t, 1),
				"seal-archive-0001.blob":      []byte("p1"),
				chunkfmt.SealIndexPartName(1): []byte("d1"),
				chunkfmt.SealIndexPartName(3): []byte("d3"),
			},
		},
		{
			name: "format-4 mixing legacy seal\\pieces.didx and split part",
			files: map[string][]byte{
				SealedHeaderFile:              makeValidSealHeaderJSON(t, 1),
				"seal-archive-0001.blob":      []byte("p1"),
				SealedIndexFile:               []byte("d0"),
				chunkfmt.SealIndexPartName(1): []byte("d1"),
			},
		},
		{
			name: "format-4 using legacy seal\\pieces.didx only",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 1),
				"seal-archive-0001.blob": []byte("p1"),
				SealedIndexFile:          []byte("d0"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sm, _ := testSessionManager(t)
			s, err := sm.Create("teststore", "host", "nas", bt)
			if err != nil {
				t.Fatal(err)
			}
			s.PathFormat = PathFormatSealedStream
			for name, data := range tc.files {
				writeFile(t, filepath.Join(s.SnapDir, name), data)
			}
			_, err = sm.Finish(s.ID)
			if !errors.Is(err, ErrIncompleteSealed) {
				t.Fatalf("Finish err = %v, want ErrIncompleteSealed", err)
			}
			if _, statErr := os.Stat(filepath.Join(s.SnapDir, "index.json")); statErr == nil {
				t.Fatal("index.json was written for incomplete format-4 session")
			}
		})
	}
}
