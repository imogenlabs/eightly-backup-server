package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"unicode/utf8"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const sealedArchiveVersion = 1

// Package variables so unit tests can exercise count limits without large allocations.
var (
	maxSealedArchiveFiles  = 1_000_000
	maxSealedArchivePieces = 2_000_000
)

type sealedPiece struct {
	ID   string `json:"id"`
	Size int64  `json:"size"`
}

type sealedFile struct {
	Path   string `json:"path,omitempty"`
	PathB  []byte `json:"path_b,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func (f sealedFile) toWire() sealedFile {
	if !utf8.ValidString(f.Path) {
		f.PathB, f.Path = []byte(f.Path), ""
	}
	return f
}

func (f sealedFile) fromWire() (sealedFile, error) {
	if f.Path != "" && f.PathB != nil {
		return sealedFile{}, errors.New("has both path and path_b set")
	}
	if f.Path == "" && len(f.PathB) == 0 {
		return sealedFile{}, errors.New("has neither path nor path_b set")
	}
	if f.PathB != nil {
		f.Path, f.PathB = string(f.PathB), nil
	}
	return f, nil
}

type sealedMeta struct {
	Header  metaHeader  `json:"header"`
	Entries []metaEntry `json:"entries"`
}

type sealedArchive struct {
	Version    int           `json:"version"` // 1
	GOOS       string        `json:"goos"`
	BackupType string        `json:"backup_type"`
	BackupID   string        `json:"backup_id"`
	BackupTime string        `json:"backup_time"`
	Pieces     []sealedPiece `json:"pieces"` // the stream, in order
	Files      []sealedFile  `json:"files"`  // in stream order, back to back
	Meta       sealedMeta    `json:"meta"`   // the header and entries meta.go carries, in wire form
}

type pieceRange struct {
	Piece    int
	From, To int64
}

// encodeSealedArchive serializes a sealed archive index to JSON, wire-encoding
// its metadata entries without mutating the caller's slice.
func encodeSealedArchive(a *sealedArchive) ([]byte, error) {
	if a == nil {
		return nil, errors.New("sealed archive is nil")
	}
	out := *a
	if out.Version == 0 {
		out.Version = sealedArchiveVersion
	}
	if out.Version != sealedArchiveVersion {
		return nil, fmt.Errorf("unsupported sealed archive version %d", out.Version)
	}
	if len(out.Files) > maxSealedArchiveFiles {
		return nil, fmt.Errorf("sealed archive has %d files, maximum is %d", len(out.Files), maxSealedArchiveFiles)
	}
	if len(out.Pieces) > maxSealedArchivePieces {
		return nil, fmt.Errorf("sealed archive has %d pieces, maximum is %d", len(out.Pieces), maxSealedArchivePieces)
	}
	if len(out.Meta.Entries) > maxMetaEntries {
		return nil, errMetaTooLarge
	}
	if out.Meta.Header.V == 0 {
		out.Meta.Header.V = metaVersion
	}
	if out.Meta.Header.V != metaVersion {
		return nil, fmt.Errorf("unsupported metadata version %d", out.Meta.Header.V)
	}
	if out.Pieces == nil {
		out.Pieces = []sealedPiece{}
	}
	if out.Files == nil {
		out.Files = []sealedFile{}
	}
	wireFiles := make([]sealedFile, len(out.Files))
	for i, f := range out.Files {
		wireFiles[i] = f.toWire()
	}
	out.Files = wireFiles
	wireEntries := make([]metaEntry, len(out.Meta.Entries))
	for i, e := range out.Meta.Entries {
		wireEntries[i] = e.toWire()
	}
	out.Meta.Entries = wireEntries
	return json.Marshal(&out)
}

// decodeSealedArchive parses and validates a sealed archive index against every
// structural, identity, overflow, path, and metadata rule that does not require
// server state (piece-list membership and planRestore are applied by restore).
func decodeSealedArchive(data []byte, backupType, backupID, backupTime string) (*sealedArchive, map[string]metaEntry, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var a sealedArchive
	if err := dec.Decode(&a); err != nil {
		return nil, nil, fmt.Errorf("parse sealed archive: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, nil, errors.New("parse sealed archive: unexpected trailing data")
	}

	if a.Version != sealedArchiveVersion {
		return nil, nil, fmt.Errorf("sealed archive version %d is not supported", a.Version)
	}
	if a.BackupType != backupType || a.BackupID != backupID || a.BackupTime != backupTime {
		return nil, nil, fmt.Errorf("this sealed backup records itself as %s at %s (type %s)", a.BackupID, a.BackupTime, a.BackupType)
	}
	if len(a.Files) > maxSealedArchiveFiles {
		return nil, nil, fmt.Errorf("sealed archive has %d files, maximum is %d", len(a.Files), maxSealedArchiveFiles)
	}
	if len(a.Pieces) > maxSealedArchivePieces {
		return nil, nil, fmt.Errorf("sealed archive has %d pieces, maximum is %d", len(a.Pieces), maxSealedArchivePieces)
	}
	if len(a.Meta.Entries) > maxMetaEntries {
		return nil, nil, errors.New("sealed archive has too many metadata entries")
	}

	var pieceSum int64
	for i, p := range a.Pieces {
		if !isLowerHex64(p.ID) {
			return nil, nil, fmt.Errorf("sealed archive piece %d has invalid id", i)
		}
		if p.Size < 1 || p.Size > int64(chunkfmt.MaxSealedPiecePlaintext) {
			return nil, nil, fmt.Errorf("sealed archive piece %d size %d outside allowed range 1..%d", i, p.Size, chunkfmt.MaxSealedPiecePlaintext)
		}
		var ok bool
		pieceSum, ok = addInt64Checked(pieceSum, p.Size)
		if !ok {
			return nil, nil, errors.New("sealed archive piece sizes overflow int64")
		}
	}

	var fileSum int64
	seenFiles := make(map[string]struct{}, len(a.Files))
	for i, f := range a.Files {
		var err error
		f, err = f.fromWire()
		if err != nil {
			return nil, nil, fmt.Errorf("sealed archive file %d %w", i, err)
		}
		a.Files[i] = f
		if !validRestorePath(f.Path) {
			return nil, nil, fmt.Errorf("sealed archive file %d has unsafe path %q", i, f.Path)
		}
		if _, dup := seenFiles[f.Path]; dup {
			return nil, nil, fmt.Errorf("sealed archive lists file %q twice", f.Path)
		}
		seenFiles[f.Path] = struct{}{}
		if f.Size < 0 {
			return nil, nil, fmt.Errorf("sealed archive file %q has negative size %d", f.Path, f.Size)
		}
		if !isLowerHex64(f.SHA256) {
			return nil, nil, fmt.Errorf("sealed archive file %q has invalid sha256", f.Path)
		}
		var ok bool
		fileSum, ok = addInt64Checked(fileSum, f.Size)
		if !ok {
			return nil, nil, errors.New("sealed archive file sizes overflow int64")
		}
	}

	if fileSum != pieceSum {
		return nil, nil, fmt.Errorf("sealed archive size mismatch: files sum to %d bytes, pieces sum to %d bytes", fileSum, pieceSum)
	}

	if a.Meta.Header.V != metaVersion {
		return nil, nil, fmt.Errorf("metadata version %d is newer than this agent understands", a.Meta.Header.V)
	}
	meta := make(map[string]metaEntry, len(a.Meta.Entries))
	for i, e := range a.Meta.Entries {
		e = e.fromWire()
		e.filterWinFields()
		if err := checkMetaEntry(e); err != nil {
			// On Windows, Unix symlinks whose paths contain ':' or '\' are
			// skipped rather than failing the restore, but genuinely malformed
			// link entries (bad path, missing/NUL target, bad attributes) must
			// still be refused.
			if e.Kind == kindLink && runtime.GOOS == "windows" && checkMetaEntryForOS(e, "linux") == nil {
				a.Meta.Header.SkippedLinks++
				a.Meta.Header.SkippedLinkPaths = append(a.Meta.Header.SkippedLinkPaths, e.Path)
				continue
			}
			return nil, nil, fmt.Errorf("metadata entry %d: %w", i, err)
		}
		if _, dup := meta[e.Path]; dup {
			return nil, nil, fmt.Errorf("metadata: %q is listed twice", e.Path)
		}
		meta[e.Path] = e
	}

	return &a, meta, nil
}

// fileRanges maps each file in a.Files to the ordered piece slices [From, To)
// that make up its contents in the packed stream. Empty files have no ranges.
func (a *sealedArchive) fileRanges() ([][]pieceRange, error) {
	if a == nil {
		return nil, errors.New("sealed archive is nil")
	}
	for i, p := range a.Pieces {
		if p.Size <= 0 {
			return nil, fmt.Errorf("piece %d has non-positive size %d", i, p.Size)
		}
	}
	ranges := make([][]pieceRange, len(a.Files))
	pIdx := 0
	var pOff int64
	for i, f := range a.Files {
		if f.Size < 0 {
			return nil, fmt.Errorf("file %q has negative size %d", f.Path, f.Size)
		}
		rem := f.Size
		for rem > 0 {
			if pIdx >= len(a.Pieces) {
				return nil, fmt.Errorf("file %q extends past end of piece stream", f.Path)
			}
			avail := a.Pieces[pIdx].Size - pOff
			take := rem
			if avail < take {
				take = avail
			}
			ranges[i] = append(ranges[i], pieceRange{
				Piece: pIdx,
				From:  pOff,
				To:    pOff + take,
			})
			pOff += take
			rem -= take
			if pOff == a.Pieces[pIdx].Size {
				pIdx++
				pOff = 0
			}
		}
	}
	if pIdx != len(a.Pieces) || pOff != 0 {
		return nil, errors.New("piece stream has trailing bytes not covered by any file")
	}
	return ranges, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func addInt64Checked(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}
