package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func TestPieceDigestSorter_MultiRunExternalSortAndDedup(t *testing.T) {
	oldCap := pieceSortRunCap
	pieceSortRunCap = 50 // force many spilled runs on disk
	defer func() { pieceSortRunCap = oldCap }()

	s, err := newPieceDigestSorter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	const uniqueCount = 500
	want := make(map[[32]byte]uint64, uniqueCount)
	var buf [8]byte
	for i := uniqueCount - 1; i >= 0; i-- {
		binary.LittleEndian.PutUint64(buf[:], uint64(i))
		dig := sha256.Sum256(buf[:])
		sz := uint64(1000 + i)
		want[dig] = sz
		// Add twice (in reverse and with duplicates) to test dedup across runs.
		if err := s.Add(dig, sz); err != nil {
			t.Fatal(err)
		}
		if i%3 == 0 {
			if err := s.Add(dig, sz); err != nil {
				t.Fatal(err)
			}
		}
	}

	var prev [32]byte
	var gotCount int
	err = s.MergeUnique(func(dig [32]byte, sz uint64) error {
		if gotCount > 0 && bytes.Compare(prev[:], dig[:]) >= 0 {
			return fmt.Errorf("not strictly ascending at %d", gotCount)
		}
		prev = dig
		if wantSz, ok := want[dig]; !ok || wantSz != sz {
			return fmt.Errorf("unexpected entry %x size %d (want %d, ok=%v)", dig[:4], sz, wantSz, ok)
		}
		gotCount++
		return nil
	})
	if err != nil {
		t.Fatalf("MergeUnique: %v", err)
	}
	if gotCount != uniqueCount {
		t.Fatalf("got %d unique digests, want %d", gotCount, uniqueCount)
	}
}

func TestPathKindSorter_ValidateSortedTree(t *testing.T) {
	oldBytes := pathSortRunBytes
	pathSortRunBytes = 256 // force multiple spilled runs
	defer func() { pathSortRunBytes = oldBytes }()

	t.Run("valid tree with dirs, files, links", func(t *testing.T) {
		s, err := newPathKindSorter(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		items := []struct {
			p string
			k byte
		}{
			{"a", pathKindDir},
			{"a/b", pathKindDir},
			{"a/b/file1.txt", pathKindFile},
			{"a/b/file1.txt", pathKindMetaFile},
			{"a/b/link1", pathKindLink},
			{"a/file2.txt", pathKindFile},
			{"a/file2.txt", pathKindMetaFile},
			{"z/deep/nested/file3.txt", pathKindFile},
		}
		for _, it := range items {
			if err := s.Add(it.p, it.k); err != nil {
				t.Fatal(err)
			}
		}
		if err := validateSortedTree(s); err != nil {
			t.Fatalf("validateSortedTree(valid): %v", err)
		}
	})

	cases := []struct {
		name  string
		items []struct {
			p string
			k byte
		}
		wantSub string
	}{
		{
			name: "duplicate file path",
			items: []struct {
				p string
				k byte
			}{
				{"a/x.txt", pathKindFile},
				{"a/x.txt", pathKindFile},
			},
			wantSub: "twice",
		},
		{
			name: "duplicate meta path",
			items: []struct {
				p string
				k byte
			}{
				{"a/dir", pathKindDir},
				{"a/dir", pathKindDir},
			},
			wantSub: "twice",
		},
		{
			name: "file and dir at same path",
			items: []struct {
				p string
				k byte
			}{
				{"a/same", pathKindFile},
				{"a/same", pathKindDir},
			},
			wantSub: "both",
		},
		{
			name: "file holding child file",
			items: []struct {
				p string
				k byte
			}{
				{"a/x", pathKindFile},
				{"a/x/child.txt", pathKindFile},
			},
			wantSub: "holds",
		},
		{
			name: "symlink holding descendant",
			items: []struct {
				p string
				k byte
			}{
				{"a/sym", pathKindLink},
				{"a/sym/sub/file.txt", pathKindFile},
			},
			wantSub: "holds",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := newPathKindSorter(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for _, it := range tc.items {
				if err := s.Add(it.p, it.k); err != nil {
					t.Fatal(err)
				}
			}
			err = validateSortedTree(s)
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%s: err = %q, want substring %q", tc.name, err.Error(), tc.wantSub)
			}
		})
	}
}
