package chunkfmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestEnforceManifestSignatureStream_MatchesSignManifestStruct(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i*7 + 3)
	}
	bt := time.Date(2026, 6, 15, 12, 34, 56, 0, time.UTC)
	ct := time.Date(2026, 6, 15, 12, 35, 10, 123456000, time.UTC)

	cases := []struct {
		name         string
		manifest     Manifest
		filesNonNull bool
	}{
		{
			name: "nil files, path_format 0, unencrypted",
			manifest: Manifest{
				BackupType: "host",
				BackupID:   "box-1",
				BackupTime: bt,
				Files:      nil,
				ChunkCount: 0,
				TotalSize:  0,
				CreatedAt:  ct,
				Encrypted:  false,
				PathFormat: 0,
			},
			filesNonNull: false,
		},
		{
			name: "empty non-nil files, path_format 2, encrypted",
			manifest: Manifest{
				BackupType: "host",
				BackupID:   "box-2",
				BackupTime: bt,
				Files:      []ManifestFile{},
				ChunkCount: 5,
				TotalSize:  1024,
				CreatedAt:  ct,
				Encrypted:  true,
				PathFormat: PathFormatEscaped,
			},
			filesNonNull: true,
		},
		{
			name: "mixed ASCII, HTML-escaped, quotes, UTF-8, U+2028/U+2029",
			manifest: Manifest{
				BackupType: "host",
				BackupID:   "box<>&\"'\u2028\u2029",
				BackupTime: bt,
				Files: []ManifestFile{
					{Filename: "simple__file.txt.didx", Size: 42, CSum: "0123456789abcdef"},
					{Filename: "weird<>&\"\\name.didx", Size: 100, CSum: "fedcba9876543210"},
					{Filename: "unicode_caf\u00e9_\u2028_\u2029.didx", Size: 0, CSum: "abcd"},
				},
				ChunkCount: 3,
				TotalSize:  142,
				CreatedAt:  ct,
				Encrypted:  true,
				PathFormat: PathFormatSealedStream,
			},
			filesNonNull: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.manifest
			// Confirm byte-for-byte identity with json.Marshal.
			wantJSON, err := json.Marshal(&m)
			if err != nil {
				t.Fatal(err)
			}
			var gotBuf bytes.Buffer
			if err := writeManifestForSigning(&gotBuf, &m, tc.filesNonNull, func(emit func(ManifestFile) error) error {
				for _, mf := range m.Files {
					if err := emit(mf); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotBuf.Bytes(), wantJSON) {
				t.Fatalf("canonical JSON mismatch:\ngot:  %s\nwant: %s", gotBuf.Bytes(), wantJSON)
			}

			// Sign with SignManifestStruct and verify with EnforceManifestSignatureStream.
			if err := SignManifestStruct(&m, key); err != nil {
				t.Fatal(err)
			}
			hdrOnly := m
			hdrOnly.Files = nil
			iter := func(emit func(ManifestFile) error) error {
				for _, mf := range m.Files {
					if err := emit(mf); err != nil {
						return err
					}
				}
				return nil
			}
			if err := EnforceManifestSignatureStream(&hdrOnly, tc.filesNonNull, iter, key, true); err != nil {
				t.Fatalf("EnforceManifestSignatureStream: %v", err)
			}

			// Tampered file entry must fail.
			if len(m.Files) > 0 {
				tamperedIter := func(emit func(ManifestFile) error) error {
					for i, mf := range m.Files {
						if i == 0 {
							mf.Size++
						}
						if err := emit(mf); err != nil {
							return err
						}
					}
					return nil
				}
				if err := EnforceManifestSignatureStream(&hdrOnly, tc.filesNonNull, tamperedIter, key, true); err == nil {
					t.Fatal("EnforceManifestSignatureStream accepted tampered file entry")
				}
			}

			// Unsigned manifest refused when requireSigned=true, allowed when false.
			unsigned := hdrOnly
			unsigned.Signature = ""
			if err := EnforceManifestSignatureStream(&unsigned, tc.filesNonNull, iter, key, true); !errors.Is(err, ErrManifestUnsigned) {
				t.Fatalf("unsigned strict err = %v, want ErrManifestUnsigned", err)
			}
			if err := EnforceManifestSignatureStream(&unsigned, tc.filesNonNull, iter, key, false); err != nil {
				t.Fatalf("unsigned non-strict err = %v, want nil", err)
			}
		})
	}
}
