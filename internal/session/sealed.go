package session

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Sealed backup constants re-exported from internal/chunkfmt.
const (
	PathFormatSealed       = chunkfmt.PathFormatSealed
	PathFormatSealedStream = chunkfmt.PathFormatSealedStream
	SealedHeaderFile       = chunkfmt.SealHeaderFile
	SealedIndexFile        = chunkfmt.SealIndexFile
	MaxSealedHeaderBytes   = 64 * 1024
)

// IsSealedPathFormat reports whether pf is a client-side sealed format (3 or 4).
func IsSealedPathFormat(pf int) bool {
	return chunkfmt.IsSealedPathFormat(pf)
}

// ErrIncompleteSealed is returned by Finish when a sealed session is missing
// its header, piece list, or contiguous archive parts 0001..N, or when
// seal.blob does not parse or disagrees with the uploaded archive parts.
// The API maps it to HTTP 400.
var ErrIncompleteSealed = errors.New("sealed backup is incomplete")

// ParseSealedArchivePart parses a sealed archive part filename of the form
// "seal-archive-NNNN.blob" (0001..9999, 10000+).
func ParseSealedArchivePart(name string) (int, bool) {
	return chunkfmt.SealArchivePartIndex(name)
}

// ValidSealedBlobName reports whether name is an allowed blob filename inside a
// sealed backup: either seal.blob or seal-archive-NNNN.blob.
func ValidSealedBlobName(name string) bool {
	if name == SealedHeaderFile {
		return true
	}
	_, ok := chunkfmt.SealArchivePartIndex(name)
	return ok
}

// ValidSealedIndexName reports whether name is an allowed index filename inside
// a sealed backup (format-3 seal\pieces.didx or format-4 seal\pieces-NNNN.didx).
func ValidSealedIndexName(name string) bool {
	return chunkfmt.IsSealedIndexName(name)
}

// ValidSealedIndexNameForFormat reports whether name is allowed for a specific
// sealed snapshot path format.
func ValidSealedIndexNameForFormat(name string, pathFormat int) bool {
	switch pathFormat {
	case PathFormatSealed:
		return name == SealedIndexFile
	case PathFormatSealedStream:
		_, ok := chunkfmt.SealIndexPartIndex(name)
		return ok
	default:
		return false
	}
}

// ValidateSealedDir verifies that a sealed snapshot directory contains a valid
// seal.blob (at most 64 KiB, parsed by chunkfmt.ParseSealHeader), either
// format-3 seal\pieces.didx or contiguous format-4 seal\pieces-0001..M.didx,
// contiguous archive parts seal-archive-0001.blob..NNNN.blob matching the
// header's archive_parts, and no other files.
func ValidateSealedDir(snapDir string) error {
	return ValidateSealedDirForFormat(snapDir, 0)
}

// ValidateSealedDirForFormat verifies a sealed snapshot directory for the given
// pathFormat (PathFormatSealed, PathFormatSealedStream, or 0 to accept either
// layout without mixing them).
func ValidateSealedDirForFormat(snapDir string, pathFormat int) error {
	d, err := os.Open(snapDir)
	if err != nil {
		return fmt.Errorf("read snapshot directory: %w", err)
	}
	defer d.Close()

	var (
		hasHeader    bool
		hasLegacyIdx bool
		maxPart      int
		parts        = map[int]bool{}
		maxIdxPart   int
		idxParts     = map[int]bool{}
	)
	for {
		entries, rerr := d.ReadDir(4096)
		for _, e := range entries {
			if e.IsDir() {
				return errors.New("unexpected directory in sealed backup")
			}
			if e.Type()&os.ModeSymlink != 0 {
				return errors.New("unexpected symlink in sealed backup")
			}
			info, ierr := e.Info()
			if ierr != nil {
				return fmt.Errorf("stat sealed backup entry: %w", ierr)
			}
			if !info.Mode().IsRegular() {
				return errors.New("unexpected non-regular file in sealed backup")
			}
			name := e.Name()
			switch {
			case name == SealedHeaderFile:
				if info.Size() > MaxSealedHeaderBytes {
					return fmt.Errorf("%s exceeds %d bytes", SealedHeaderFile, MaxSealedHeaderBytes)
				}
				hasHeader = true
			case name == SealedIndexFile:
				hasLegacyIdx = true
			default:
				if n, ok := chunkfmt.SealArchivePartIndex(name); ok {
					parts[n] = true
					if n > maxPart {
						maxPart = n
					}
					continue
				}
				if n, ok := chunkfmt.SealIndexPartIndex(name); ok {
					idxParts[n] = true
					if n > maxIdxPart {
						maxIdxPart = n
					}
					continue
				}
				// Never echo an unexpected filename in case a faulty client
				// tried to place a user path inside a sealed backup.
				return errors.New("unexpected file in sealed backup")
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("read snapshot directory: %w", rerr)
		}
	}
	if !hasHeader {
		return fmt.Errorf("missing %s", SealedHeaderFile)
	}
	switch pathFormat {
	case PathFormatSealed:
		if len(idxParts) > 0 {
			return errors.New("unexpected file in sealed backup")
		}
		if !hasLegacyIdx {
			return fmt.Errorf("missing %s", SealedIndexFile)
		}
	case PathFormatSealedStream:
		if hasLegacyIdx {
			return errors.New("unexpected file in sealed backup")
		}
		if len(idxParts) == 0 {
			return fmt.Errorf("missing %s", chunkfmt.SealIndexPartName(1))
		}
		if len(idxParts) != maxIdxPart {
			for i := 1; i <= maxIdxPart; i++ {
				if !idxParts[i] {
					return fmt.Errorf("missing %s", chunkfmt.SealIndexPartName(i))
				}
			}
			return errors.New("piece index parts are not contiguous from 0001")
		}
	default:
		if hasLegacyIdx && len(idxParts) > 0 {
			return errors.New("sealed backup mixes format-3 and format-4 piece lists")
		}
		if !hasLegacyIdx && len(idxParts) == 0 {
			return fmt.Errorf("missing %s", SealedIndexFile)
		}
		if len(idxParts) > 0 && len(idxParts) != maxIdxPart {
			for i := 1; i <= maxIdxPart; i++ {
				if !idxParts[i] {
					return fmt.Errorf("missing %s", chunkfmt.SealIndexPartName(i))
				}
			}
			return errors.New("piece index parts are not contiguous from 0001")
		}
	}
	if len(parts) == 0 {
		return errors.New("missing seal-archive-0001.blob")
	}
	if len(parts) != maxPart {
		for i := 1; i <= maxPart; i++ {
			if !parts[i] {
				return fmt.Errorf("missing %s", chunkfmt.SealArchivePartName(i))
			}
		}
		return errors.New("archive parts are not contiguous from 0001")
	}
	headerPath := filepath.Join(snapDir, SealedHeaderFile)
	hf, err := os.Open(headerPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", SealedHeaderFile, err)
	}
	defer hf.Close()
	if hfi, err := hf.Stat(); err != nil {
		return fmt.Errorf("stat %s: %w", SealedHeaderFile, err)
	} else if !hfi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", SealedHeaderFile)
	}
	headerBytes, err := io.ReadAll(io.LimitReader(hf, MaxSealedHeaderBytes+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", SealedHeaderFile, err)
	}
	if len(headerBytes) > MaxSealedHeaderBytes {
		return fmt.Errorf("%s exceeds %d bytes", SealedHeaderFile, MaxSealedHeaderBytes)
	}
	hdr, err := chunkfmt.ParseSealHeader(headerBytes)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", SealedHeaderFile, err)
	}
	if hdr.ArchiveParts != maxPart {
		return fmt.Errorf("%s declares %d archive part(s), got %d", SealedHeaderFile, hdr.ArchiveParts, maxPart)
	}
	return nil
}
