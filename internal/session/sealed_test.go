package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestSealedNameValidation(t *testing.T) {
	validBlobs := []string{
		"seal.blob",
		"seal-archive-0001.blob",
		"seal-archive-0002.blob",
		"seal-archive-0999.blob",
		"seal-archive-1000.blob",
		"seal-archive-1001.blob",
		"seal-archive-10000.blob",
	}
	for _, name := range validBlobs {
		if !ValidSealedBlobName(name) {
			t.Errorf("ValidSealedBlobName(%q) = false, want true", name)
		}
	}

	invalidBlobs := []string{
		"",
		"SEAL.BLOB",
		"seal.BLOB",
		"ebs-meta-0001.blob",
		"secret.blob",
		"seal-archive-0000.blob",
		"seal-archive-1.blob",
		"seal-archive-01.blob",
		"seal-archive-001.blob",
		"seal-archive-00001.blob",
		"seal-archive-+001.blob",
		"seal-archive-0001.BLOB",
		"../seal.blob",
		"sub/seal.blob",
		chunkfmt.SealIndexFile,
	}
	for _, name := range invalidBlobs {
		if ValidSealedBlobName(name) {
			t.Errorf("ValidSealedBlobName(%q) = true, want false", name)
		}
	}

	if !ValidSealedIndexName(chunkfmt.SealIndexFile) {
		t.Errorf("ValidSealedIndexName(%s) = false, want true", chunkfmt.SealIndexFile)
	}
	for _, name := range []string{"", "a.didx", `seal\pieces.DIDX`, `SEAL\pieces.didx`, `seal\pieces.fidx`, "seal/pieces.didx", "etc__passwd.didx"} {
		if ValidSealedIndexName(name) {
			t.Errorf("ValidSealedIndexName(%q) = true, want false", name)
		}
	}
}

func TestSession_FinishSealed_ValidatesRequiredFilesAndSequence(t *testing.T) {
	bt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	t.Run("complete single archive part succeeds", func(t *testing.T) {
		sm, _ := testSessionManager(t)
		s, err := sm.Create("teststore", "host", "vault", bt)
		if err != nil {
			t.Fatal(err)
		}
		s.PathFormat = PathFormatSealed

		writeFile(t, filepath.Join(s.SnapDir, SealedHeaderFile), makeValidSealHeaderJSON(t, 1))
		writeFile(t, filepath.Join(s.SnapDir, "seal-archive-0001.blob"), []byte("archive-1"))
		writeFile(t, filepath.Join(s.SnapDir, SealedIndexFile), []byte("didx"))

		m, err := sm.Finish(s.ID)
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		if m.PathFormat != PathFormatSealed {
			t.Fatalf("manifest PathFormat = %d, want %d", m.PathFormat, PathFormatSealed)
		}
		if len(m.Files) != 3 {
			t.Fatalf("manifest files = %d, want 3", len(m.Files))
		}
	})

	t.Run("complete contiguous archive parts succeed", func(t *testing.T) {
		sm, _ := testSessionManager(t)
		s, err := sm.Create("teststore", "host", "vault", bt)
		if err != nil {
			t.Fatal(err)
		}
		s.PathFormat = PathFormatSealed

		writeFile(t, filepath.Join(s.SnapDir, SealedHeaderFile), makeValidSealHeaderJSON(t, 3))
		writeFile(t, filepath.Join(s.SnapDir, "seal-archive-0001.blob"), []byte("p1"))
		writeFile(t, filepath.Join(s.SnapDir, "seal-archive-0002.blob"), []byte("p2"))
		writeFile(t, filepath.Join(s.SnapDir, "seal-archive-0003.blob"), []byte("p3"))
		writeFile(t, filepath.Join(s.SnapDir, SealedIndexFile), []byte("didx"))

		m, err := sm.Finish(s.ID)
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		if m.PathFormat != PathFormatSealed || len(m.Files) != 5 {
			t.Fatalf("got PathFormat=%d files=%d, want 3 and 5", m.PathFormat, len(m.Files))
		}
	})

	cases := []struct {
		name    string
		files   map[string][]byte
		wantErr string
	}{
		{
			name: "missing seal.blob",
			files: map[string][]byte{
				"seal-archive-0001.blob": []byte("p1"),
				SealedIndexFile:          []byte("didx"),
			},
			wantErr: "missing " + SealedHeaderFile,
		},
		{
			name: "missing seal-archive-0001.blob",
			files: map[string][]byte{
				SealedHeaderFile: makeValidSealHeaderJSON(t, 1),
				SealedIndexFile:  []byte("didx"),
			},
			wantErr: "missing seal-archive-0001.blob",
		},
		{
			name: "missing piece list",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 1),
				"seal-archive-0001.blob": []byte("p1"),
			},
			wantErr: "missing " + SealedIndexFile,
		},
		{
			name: "archive part gap 0001 and 0003",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 3),
				"seal-archive-0001.blob": []byte("p1"),
				"seal-archive-0003.blob": []byte("p3"),
				SealedIndexFile:          []byte("didx"),
			},
			wantErr: "missing seal-archive-0002.blob",
		},
		{
			name: "archive parts start at 0002",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 2),
				"seal-archive-0002.blob": []byte("p2"),
				SealedIndexFile:          []byte("didx"),
			},
			wantErr: "missing seal-archive-0001.blob",
		},
		{
			name: "unexpected extra file",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 1),
				"seal-archive-0001.blob": []byte("p1"),
				SealedIndexFile:          []byte("didx"),
				"leaked-secret.didx":     []byte("nope"),
			},
			wantErr: "unexpected file in sealed backup",
		},
		{
			name: "oversize seal.blob",
			files: map[string][]byte{
				SealedHeaderFile:         bytes.Repeat([]byte("a"), MaxSealedHeaderBytes+1),
				"seal-archive-0001.blob": []byte("p1"),
				SealedIndexFile:          []byte("didx"),
			},
			wantErr: "exceeds",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sm, _ := testSessionManager(t)
			s, err := sm.Create("teststore", "host", "vault", bt)
			if err != nil {
				t.Fatal(err)
			}
			s.PathFormat = PathFormatSealed
			for name, data := range tc.files {
				writeFile(t, filepath.Join(s.SnapDir, name), data)
			}

			_, err = sm.Finish(s.ID)
			if !errors.Is(err, ErrIncompleteSealed) {
				t.Fatalf("Finish err = %v, want ErrIncompleteSealed", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Finish err = %q, want substring %q", err.Error(), tc.wantErr)
			}
			if _, statErr := os.Stat(filepath.Join(s.SnapDir, "index.json")); statErr == nil {
				t.Fatal("index.json was written for an incomplete sealed session")
			}
		})
	}

	t.Run("format 0 and 2 sessions are unaffected", func(t *testing.T) {
		for _, pf := range []int{0, chunkfmt.PathFormatEscaped} {
			sm, _ := testSessionManager(t)
			s, err := sm.Create("teststore", "host", "plain", bt)
			if err != nil {
				t.Fatal(err)
			}
			s.PathFormat = pf
			writeFile(t, filepath.Join(s.SnapDir, "doc.txt.didx"), []byte("idx"))
			m, err := sm.Finish(s.ID)
			if err != nil {
				t.Fatalf("Finish(path_format=%d): %v", pf, err)
			}
			if m.PathFormat != pf {
				t.Fatalf("PathFormat = %d, want %d", m.PathFormat, pf)
			}
		}
	})
}

func makeValidSealHeaderJSON(t *testing.T, archiveParts int) []byte {
	t.Helper()
	var k chunkfmt.SealKey
	k[0] = 7
	salt := bytes.Repeat([]byte{0x11}, 32)
	archiveSalt := bytes.Repeat([]byte{0x22}, 32)
	pub, _ := k.CheckKeyPair()
	hdr := chunkfmt.SealHeader{
		Format:         "ebs-sealed-v1",
		KDF:            "pbkdf2-sha256",
		Iterations:     600_000,
		Salt:           salt,
		ArchiveSalt:    archiveSalt,
		CheckPublicKey: pub,
		ArchiveParts:   archiveParts,
	}
	b, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSession_FinishSealed_ValidatesHeaderAndArchiveParts(t *testing.T) {
	bt := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)

	cases := []struct {
		name  string
		files map[string][]byte
	}{
		{
			name: "invalid seal.blob json",
			files: map[string][]byte{
				SealedHeaderFile:         []byte(`{"format":"ebs-sealed-v1"}`),
				"seal-archive-0001.blob": []byte("p1"),
				SealedIndexFile:          []byte("didx"),
			},
		},
		{
			name: "header archive_parts higher than uploaded parts",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 2),
				"seal-archive-0001.blob": []byte("p1"),
				SealedIndexFile:          []byte("didx"),
			},
		},
		{
			name: "header archive_parts lower than uploaded parts",
			files: map[string][]byte{
				SealedHeaderFile:         makeValidSealHeaderJSON(t, 1),
				"seal-archive-0001.blob": []byte("p1"),
				"seal-archive-0002.blob": []byte("p2"),
				SealedIndexFile:          []byte("didx"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sm, _ := testSessionManager(t)
			s, err := sm.Create("teststore", "host", "vault", bt)
			if err != nil {
				t.Fatal(err)
			}
			s.PathFormat = PathFormatSealed
			for name, data := range tc.files {
				writeFile(t, filepath.Join(s.SnapDir, name), data)
			}
			_, err = sm.Finish(s.ID)
			if !errors.Is(err, ErrIncompleteSealed) {
				t.Fatalf("Finish err = %v, want ErrIncompleteSealed", err)
			}
		})
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
