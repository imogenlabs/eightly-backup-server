package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Sealed backup constants re-exported from internal/chunkfmt.
const (
	PathFormatSealed      = chunkfmt.PathFormatSealed
	SealedHeaderFile      = chunkfmt.SealHeaderFile
	SealedIndexFile       = chunkfmt.SealIndexFile
	MaxSealedHeaderBytes  = 64 * 1024
	MaxSealedArchiveParts = 1000
)

// ErrIncompleteSealed is returned by Finish when a sealed session is missing
// its header, piece list, or contiguous archive parts 0001..N, or when
// seal.blob does not parse or disagrees with the uploaded archive parts.
// The API maps it to HTTP 400.
var ErrIncompleteSealed = errors.New("sealed backup is incomplete")

// ParseSealedArchivePart parses a sealed archive part filename of the form
// "seal-archive-NNNN.blob" where NNNN is four ASCII digits from 0001 to 1000.
func ParseSealedArchivePart(name string) (int, bool) {
	return chunkfmt.SealArchivePartIndex(name)
}

// ValidSealedBlobName reports whether name is an allowed blob filename inside a
// sealed backup: either seal.blob or seal-archive-NNNN.blob (0001..1000).
func ValidSealedBlobName(name string) bool {
	if name == SealedHeaderFile {
		return true
	}
	_, ok := chunkfmt.SealArchivePartIndex(name)
	return ok
}

// ValidSealedIndexName reports whether name is the single allowed index
// filename inside a sealed backup (seal\pieces.didx).
func ValidSealedIndexName(name string) bool {
	return name == SealedIndexFile
}

// ValidateSealedDir verifies that a sealed snapshot directory contains a valid
// seal.blob (at most 64 KiB, parsed by chunkfmt.ParseSealHeader),
// seal\pieces.didx, contiguous archive parts seal-archive-0001.blob..NNNN.blob
// matching the header's archive_parts, and no other files.
func ValidateSealedDir(snapDir string) error {
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return fmt.Errorf("read snapshot directory: %w", err)
	}
	var (
		hasHeader bool
		hasIndex  bool
		maxPart   int
		parts     = map[int]bool{}
	)
	for _, e := range entries {
		if e.IsDir() {
			return errors.New("unexpected directory in sealed backup")
		}
		name := e.Name()
		switch {
		case name == SealedHeaderFile:
			info, ierr := e.Info()
			if ierr != nil {
				return fmt.Errorf("stat %s: %w", SealedHeaderFile, ierr)
			}
			if info.Size() > MaxSealedHeaderBytes {
				return fmt.Errorf("%s exceeds %d bytes", SealedHeaderFile, MaxSealedHeaderBytes)
			}
			hasHeader = true
		case name == SealedIndexFile:
			hasIndex = true
		default:
			n, ok := chunkfmt.SealArchivePartIndex(name)
			if !ok {
				// Never echo an unexpected filename in case a faulty client
				// tried to place a user path inside a sealed backup.
				return errors.New("unexpected file in sealed backup")
			}
			parts[n] = true
			if n > maxPart {
				maxPart = n
			}
		}
	}
	if !hasHeader {
		return fmt.Errorf("missing %s", SealedHeaderFile)
	}
	if !hasIndex {
		return fmt.Errorf("missing %s", SealedIndexFile)
	}
	if len(parts) == 0 {
		return errors.New("missing seal-archive-0001.blob")
	}
	if len(parts) != maxPart {
		for i := 1; i <= maxPart; i++ {
			if !parts[i] {
				return fmt.Errorf("missing seal-archive-%04d.blob", i)
			}
		}
		return errors.New("archive parts are not contiguous from 0001")
	}
	headerBytes, err := os.ReadFile(filepath.Join(snapDir, SealedHeaderFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", SealedHeaderFile, err)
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
