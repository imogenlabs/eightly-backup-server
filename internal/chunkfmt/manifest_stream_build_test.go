package chunkfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStreamBuildSignWriteManifest_MatchesLegacy(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i*13 + 5)
	}
	bt := time.Date(2026, 7, 1, 10, 20, 30, 0, time.UTC)
	ct := time.Date(2026, 7, 1, 10, 21, 0, 500000000, time.UTC)

	cases := []struct {
		name       string
		files      []ManifestFile
		pathFormat int
		encrypted  bool
		sign       bool
	}{
		{
			name:       "zero files unsigned",
			files:      nil,
			pathFormat: 0,
			encrypted:  false,
			sign:       false,
		},
		{
			name: "single file signed escaped",
			files: []ManifestFile{
				{Filename: "disk0.fidx", Size: 4096, CSum: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
			},
			pathFormat: PathFormatEscaped,
			encrypted:  true,
			sign:       true,
		},
		{
			name: "multiple files with special chars signed format 4",
			files: []ManifestFile{
				{Filename: "a.didx", Size: 100, CSum: "aaaa"},
				{Filename: "weird<>&\"\\file.didx", Size: 250, CSum: "bbbb"},
				{Filename: "caf\u00e9_\u2028_\u2029.didx", Size: 0, CSum: "cccc"},
			},
			pathFormat: PathFormatSealedStream,
			encrypted:  true,
			sign:       true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			legacyDir := t.TempDir()
			streamDir := t.TempDir()

			legacy := &Manifest{
				BackupType: "host",
				BackupID:   "box-parity",
				BackupTime: bt,
				Files:      tc.files,
				ChunkCount: 7,
				CreatedAt:  ct,
				Encrypted:  tc.encrypted,
				PathFormat: tc.pathFormat,
			}
			for _, f := range tc.files {
				legacy.TotalSize += f.Size
			}
			if tc.sign {
				if err := SignManifestStruct(legacy, key); err != nil {
					t.Fatalf("SignManifestStruct: %v", err)
				}
			}
			if err := WriteManifest(legacyDir, legacy); err != nil {
				t.Fatalf("WriteManifest: %v", err)
			}

			streamed := &Manifest{
				BackupType: "host",
				BackupID:   "box-parity",
				BackupTime: bt,
				ChunkCount: 7,
				CreatedAt:  ct,
				Encrypted:  tc.encrypted,
				PathFormat: tc.pathFormat,
			}
			var keyPtr *[32]byte
			if tc.sign {
				keyPtr = &key
			}
			count, err := StreamBuildSignWriteManifest(streamDir, streamed, keyPtr, true, func(emit func(ManifestFile) error) error {
				for _, mf := range tc.files {
					if err := emit(mf); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("StreamBuildSignWriteManifest: %v", err)
			}
			if count != int64(len(tc.files)) {
				t.Fatalf("count = %d, want %d", count, len(tc.files))
			}

			wantBytes, err := os.ReadFile(filepath.Join(legacyDir, "index.json"))
			if err != nil {
				t.Fatal(err)
			}
			gotBytes, err := os.ReadFile(filepath.Join(streamDir, "index.json"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotBytes, wantBytes) {
				t.Fatalf("index.json mismatch:\ngot:\n%s\nwant:\n%s", gotBytes, wantBytes)
			}

			// Exclusive write must refuse overwriting an existing manifest.
			if _, err := StreamBuildSignWriteManifest(streamDir, streamed, keyPtr, true, func(func(ManifestFile) error) error { return nil }); !errors.Is(err, ErrManifestExists) {
				t.Fatalf("second exclusive write err = %v, want ErrManifestExists", err)
			}

			// StreamManifestAndHash must match raw SHA-256 byte-for-byte.
			rawSum := sha256.Sum256(gotBytes)
			wantHash := hex.EncodeToString(rawSum[:])
			parsed, filesNonNull, gotHash, err := StreamManifestAndHash(streamDir, nil)
			if err != nil {
				t.Fatalf("StreamManifestAndHash: %v", err)
			}
			if gotHash != wantHash {
				t.Fatalf("hash = %s, want %s", gotHash, wantHash)
			}
			if tc.sign {
				if err := EnforceManifestSignatureStream(parsed, filesNonNull, func(emit func(ManifestFile) error) error {
					_, _, rerr := StreamManifest(streamDir, emit)
					return rerr
				}, key, true); err != nil {
					t.Fatalf("EnforceManifestSignatureStream: %v", err)
				}
			}
		})
	}
}

func TestStreamDynamicIndex_HeaderedHeaderlessAndFileWriter(t *testing.T) {
	entries := []DynamicEntry{
		{EndOffset: 100, Digest: sha256.Sum256([]byte("c1"))},
		{EndOffset: 350, Digest: sha256.Sum256([]byte("c2"))},
		{EndOffset: 900, Digest: sha256.Sum256([]byte("c3"))},
	}

	// DynamicIndexFileWriter round-trip must match WriteDynamicIndex byte-for-byte.
	var want bytes.Buffer
	if err := WriteDynamicIndex(&want, entries); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(t.TempDir(), "didx-*.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w, err := NewDynamicIndexFileWriter(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := w.WriteEntry(e); err != nil {
			t.Fatal(err)
		}
	}
	sz, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if sz != int64(want.Len()) {
		t.Fatalf("size = %d, want %d", sz, want.Len())
	}
	gotRaw, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRaw, want.Bytes()) {
		t.Fatal("DynamicIndexFileWriter output differs from WriteDynamicIndex")
	}

	// Stream headered.
	var got []DynamicEntry
	if err := StreamDynamicIndex(bytes.NewReader(gotRaw), func(e DynamicEntry) error {
		got = append(got, e)
		return nil
	}); err != nil {
		t.Fatalf("StreamDynamicIndex headered: %v", err)
	}
	if len(got) != len(entries) || got[2] != entries[2] {
		t.Fatalf("headered entries = %+v, want %+v", got, entries)
	}

	// Stream headerless (EOS-2453).
	var bare bytes.Buffer
	var eb [40]byte
	for _, e := range entries {
		binary.LittleEndian.PutUint64(eb[0:8], e.EndOffset)
		copy(eb[8:40], e.Digest[:])
		bare.Write(eb[:])
	}
	got = nil
	if err := StreamDynamicIndex(bytes.NewReader(bare.Bytes()), func(e DynamicEntry) error {
		got = append(got, e)
		return nil
	}); err != nil {
		t.Fatalf("StreamDynamicIndex headerless: %v", err)
	}
	if len(got) != len(entries) || got[1] != entries[1] {
		t.Fatalf("headerless entries = %+v, want %+v", got, entries)
	}

	// Truncated headered and headerless must fail closed.
	if err := StreamDynamicIndex(bytes.NewReader(gotRaw[:len(gotRaw)-7]), nil); err == nil {
		t.Fatal("truncated headered didx was accepted")
	}
	if err := StreamDynamicIndex(bytes.NewReader(bare.Bytes()[:len(bare.Bytes())-13]), nil); err == nil {
		t.Fatal("truncated headerless didx was accepted")
	}
}
