package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func makeValidSealedArchive() *sealedArchive {
	mode644 := uint32(0o644)
	mode755 := uint32(0o755)
	uid := 1000
	gid := 1000
	return &sealedArchive{
		Version:    1,
		GOOS:       runtime.GOOS,
		BackupType: "host",
		BackupID:   "workstation",
		BackupTime: "2026-12-14T22:00:00Z",
		Pieces: []sealedPiece{
			{ID: strings.Repeat("a", 64), Size: 10},
			{ID: strings.Repeat("b", 64), Size: 5},
		},
		Files: []sealedFile{
			{Path: "docs/empty.txt", Size: 0, SHA256: sha256Hex("")},
			{Path: "docs/a.txt", Size: 12, SHA256: sha256Hex("twelve bytes")},
			{Path: "docs/b.txt", Size: 3, SHA256: sha256Hex("end")},
		},
		Meta: sealedMeta{
			Header: metaHeader{V: metaVersion, OS: runtime.GOOS},
			Entries: []metaEntry{
				{Path: "docs", Kind: kindDir, Mode: &mode755, UID: &uid, GID: &gid, MTime: 1700000000},
				{Path: "docs/empty.txt", Kind: kindFile, Mode: &mode644, MTime: 1700000001},
				{Path: "docs/a.txt", Kind: kindFile, Mode: &mode644, UID: &uid, GID: &gid, MTime: 1700000002},
				{Path: "docs/b.txt", Kind: kindFile, Mode: &mode644, MTime: 1700000003},
				{Path: "docs/latest", Kind: kindLink, Target: "a.txt", MTime: 1700000004},
			},
		},
	}
}

func TestSealedArchiveRoundTrip(t *testing.T) {
	orig := makeValidSealedArchive()
	// Include a non-UTF-8 link target on Unix to prove wire encoding round-trips.
	if runtime.GOOS != "windows" {
		orig.Meta.Entries = append(orig.Meta.Entries, metaEntry{
			Path:   "docs/raw-\xff-link",
			Kind:   kindLink,
			Target: "target-\xfe",
		})
	}

	raw, err := encodeSealedArchive(orig)
	if err != nil {
		t.Fatalf("encodeSealedArchive: %v", err)
	}

	got, meta, err := decodeSealedArchive(raw, "host", "workstation", "2026-12-14T22:00:00Z")
	if err != nil {
		t.Fatalf("decodeSealedArchive: %v", err)
	}
	if got.Version != 1 || got.BackupID != "workstation" || len(got.Files) != 3 || len(got.Pieces) != 2 {
		t.Fatalf("unexpected decoded archive: %+v", got)
	}
	if meta["docs"].Kind != kindDir || meta["docs/a.txt"].Kind != kindFile {
		t.Fatalf("unexpected metadata map: %+v", meta)
	}
	if runtime.GOOS != "windows" {
		if meta["docs/latest"].Kind != kindLink || meta["docs/latest"].Target != "a.txt" {
			t.Fatalf("unexpected link entry: %+v", meta["docs/latest"])
		}
		rawLink, ok := meta["docs/raw-\xff-link"]
		if !ok || rawLink.Target != "target-\xfe" {
			t.Fatalf("non-UTF-8 metadata entry did not round-trip: %+v", rawLink)
		}
	}
}

func TestSealedArchiveFileRanges(t *testing.T) {
	a := &sealedArchive{
		Pieces: []sealedPiece{
			{ID: strings.Repeat("1", 64), Size: 10},
			{ID: strings.Repeat("2", 64), Size: 10},
			{ID: strings.Repeat("3", 64), Size: 10},
		},
		Files: []sealedFile{
			{Path: "empty-start", Size: 0},
			{Path: "inside-one", Size: 4},
			{Path: "shared-piece", Size: 3},
			{Path: "empty-mid", Size: 0},
			{Path: "across-three", Size: 18}, // 3 from p0, 10 from p1, 5 from p2
			{Path: "tail", Size: 5},          // 5 from p2
			{Path: "empty-end", Size: 0},
		},
	}

	got, err := a.fileRanges()
	if err != nil {
		t.Fatalf("fileRanges: %v", err)
	}
	want := [][]pieceRange{
		nil,
		{{Piece: 0, From: 0, To: 4}},
		{{Piece: 0, From: 4, To: 7}},
		nil,
		{{Piece: 0, From: 7, To: 10}, {Piece: 1, From: 0, To: 10}, {Piece: 2, From: 0, To: 5}},
		{{Piece: 2, From: 5, To: 10}},
		nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fileRanges mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}

	// Empty archive (no files, no pieces).
	empty := &sealedArchive{}
	emptyRanges, err := empty.fileRanges()
	if err != nil || len(emptyRanges) != 0 {
		t.Fatalf("empty fileRanges = (%v, %v)", emptyRanges, err)
	}
}

func TestDecodeSealedArchiveRefusals(t *testing.T) {
	runBad := func(name string, mutate func(*sealedArchive)) {
		t.Run(name, func(t *testing.T) {
			a := makeValidSealedArchive()
			mutate(a)
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := decodeSealedArchive(raw, "host", "workstation", "2026-12-14T22:00:00Z"); err == nil {
				t.Errorf("decodeSealedArchive accepted %s", name)
			}
		})
	}

	runBad("version 2", func(a *sealedArchive) { a.Version = 2 })
	runBad("version 0", func(a *sealedArchive) { a.Version = 0 })
	runBad("parent traversal path", func(a *sealedArchive) { a.Files[1].Path = "../x" })
	runBad("absolute path", func(a *sealedArchive) { a.Files[1].Path = "/etc/passwd" })
	runBad("duplicate file path", func(a *sealedArchive) { a.Files[2].Path = a.Files[1].Path })
	runBad("piece id uppercase", func(a *sealedArchive) { a.Pieces[0].ID = strings.Repeat("A", 64) })
	runBad("piece id short", func(a *sealedArchive) { a.Pieces[0].ID = strings.Repeat("a", 63) })
	runBad("piece id non-hex", func(a *sealedArchive) { a.Pieces[0].ID = strings.Repeat("g", 64) })
	runBad("piece size 0", func(a *sealedArchive) { a.Pieces[0].Size = 0; a.Pieces[1].Size = 15 })
	runBad("piece size over cap", func(a *sealedArchive) {
		a.Pieces = []sealedPiece{{ID: strings.Repeat("a", 64), Size: int64(chunkfmt.MaxSealedPiecePlaintext) + 1}}
		a.Files = []sealedFile{{Path: "big.bin", Size: int64(chunkfmt.MaxSealedPiecePlaintext) + 1, SHA256: sha256Hex("x")}}
	})
	runBad("negative file size", func(a *sealedArchive) { a.Files[1].Size = -1 })
	runBad("sums differ", func(a *sealedArchive) { a.Files[1].Size = 11 })
	runBad("file sum overflows int64", func(a *sealedArchive) {
		a.Files = []sealedFile{
			{Path: "a", Size: math.MaxInt64 - 5, SHA256: sha256Hex("a")},
			{Path: "b", Size: 10, SHA256: sha256Hex("b")},
		}
	})
	runBad("bad file sha256", func(a *sealedArchive) { a.Files[1].SHA256 = "not-a-hash" })
	runBad("bad metadata entry path", func(a *sealedArchive) { a.Meta.Entries[0].Path = "../escape" })
	runBad("bad metadata version", func(a *sealedArchive) { a.Meta.Header.V = 99 })

	// File sum overflow must be caught specifically as an overflow, not wrapped wraparound.
	t.Run("file sum overflow error", func(t *testing.T) {
		a := makeValidSealedArchive()
		a.Files = []sealedFile{
			{Path: "a", Size: math.MaxInt64 - 5, SHA256: sha256Hex("a")},
			{Path: "b", Size: 10, SHA256: sha256Hex("b")},
		}
		raw, _ := json.Marshal(a)
		_, _, err := decodeSealedArchive(raw, "host", "workstation", "2026-12-14T22:00:00Z")
		if err == nil || !strings.Contains(err.Error(), "overflow") {
			t.Fatalf("expected overflow error, got %v", err)
		}
	})

	// Removed total file cap: lowering maxSealedArchiveFiles must not refuse a valid archive.
	t.Run("no total file cap", func(t *testing.T) {
		old := maxSealedArchiveFiles
		maxSealedArchiveFiles = 2
		defer func() { maxSealedArchiveFiles = old }()
		raw, err := encodeSealedArchive(makeValidSealedArchive())
		if err != nil {
			t.Fatalf("encodeSealedArchive refused archive past old file cap: %v", err)
		}
		got, _, err := decodeSealedArchive(raw, "host", "workstation", "2026-12-14T22:00:00Z")
		if err != nil {
			t.Fatalf("decodeSealedArchive refused archive past old file cap: %v", err)
		}
		if len(got.Files) != 3 {
			t.Fatalf("decoded files = %d, want 3", len(got.Files))
		}
	})

	// Removed total piece cap: lowering maxSealedArchivePieces must not refuse a valid archive.
	t.Run("no total piece cap", func(t *testing.T) {
		old := maxSealedArchivePieces
		maxSealedArchivePieces = 1
		defer func() { maxSealedArchivePieces = old }()
		rawDirect, _ := json.Marshal(makeValidSealedArchive())
		got, _, err := decodeSealedArchive(rawDirect, "host", "workstation", "2026-12-14T22:00:00Z")
		if err != nil {
			t.Fatalf("decodeSealedArchive refused archive past old piece cap: %v", err)
		}
		if len(got.Pieces) != 2 {
			t.Fatalf("decoded pieces = %d, want 2", len(got.Pieces))
		}
	})

	// Mismatched backup identity must give clear message naming recorded id and time, not "wrong password".
	raw, err := encodeSealedArchive(makeValidSealedArchive())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, typ, id, ts string
	}{
		{"wrong type", "vm", "workstation", "2026-12-14T22:00:00Z"},
		{"wrong id", "host", "other-host", "2026-12-14T22:00:00Z"},
		{"wrong time", "host", "workstation", "2026-12-14T23:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := decodeSealedArchive(raw, tc.typ, tc.id, tc.ts)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			msg := err.Error()
			wantSub := "this sealed backup records itself as workstation at 2026-12-14T22:00:00Z"
			if !strings.Contains(msg, wantSub) {
				t.Errorf("error %q does not contain %q", msg, wantSub)
			}
			if strings.Contains(strings.ToLower(msg), "wrong password") {
				t.Errorf("error %q must not say wrong password", msg)
			}
		})
	}
}

func TestAddInt64Checked(t *testing.T) {
	if got, ok := addInt64Checked(10, 20); !ok || got != 30 {
		t.Fatalf("addInt64Checked(10, 20) = (%d, %v), want (30, true)", got, ok)
	}
	if got, ok := addInt64Checked(math.MaxInt64-5, 5); !ok || got != math.MaxInt64 {
		t.Fatalf("addInt64Checked(MaxInt64-5, 5) = (%d, %v), want (MaxInt64, true)", got, ok)
	}
	if _, ok := addInt64Checked(math.MaxInt64-5, 6); ok {
		t.Fatal("addInt64Checked(MaxInt64-5, 6) should overflow")
	}
	if _, ok := addInt64Checked(math.MaxInt64, 1); ok {
		t.Fatal("addInt64Checked(MaxInt64, 1) should overflow")
	}
	if got, ok := addInt64Checked(1, -1); !ok || got != 0 {
		t.Fatalf("addInt64Checked(1, -1) = (%d, %v), want (0, true)", got, ok)
	}
	if _, ok := addInt64Checked(math.MinInt64, -1); ok {
		t.Fatal("addInt64Checked(MinInt64, -1) should underflow")
	}
}
