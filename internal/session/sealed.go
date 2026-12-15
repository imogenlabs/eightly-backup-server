package session

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Plain constants for sealed backups (path_format 3). A later part replaces
// these with the sealing library's constants once internal/chunkfmt/seal.go
// lands.
const (
	PathFormatSealed      = 3
	SealedHeaderFile      = "seal.blob"
	SealedIndexFile       = "__sealed|.didx"
	SealedArchivePrefix   = "seal-archive-"
	SealedArchiveSuffix   = ".blob"
	MaxSealedHeaderBytes  = 64 * 1024
	MaxSealedArchiveParts = 1000
)

// ErrIncompleteSealed is returned by Finish when a sealed session is missing
// its header, piece list, or contiguous archive parts 0001..N. The API maps it
// to HTTP 400.
var ErrIncompleteSealed = errors.New("sealed backup is incomplete")

// ParseSealedArchivePart parses a sealed archive part filename of the form
// "seal-archive-NNNN.blob" where NNNN is four ASCII digits from 0001 to 1000.
func ParseSealedArchivePart(name string) (int, bool) {
	if !strings.HasPrefix(name, SealedArchivePrefix) || !strings.HasSuffix(name, SealedArchiveSuffix) {
		return 0, false
	}
	mid := name[len(SealedArchivePrefix) : len(name)-len(SealedArchiveSuffix)]
	if len(mid) != 4 {
		return 0, false
	}
	n := 0
	for i := 0; i < 4; i++ {
		c := mid[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if n < 1 || n > MaxSealedArchiveParts {
		return 0, false
	}
	return n, true
}

// ValidSealedBlobName reports whether name is an allowed blob filename inside a
// sealed backup: either seal.blob or seal-archive-NNNN.blob (0001..1000).
func ValidSealedBlobName(name string) bool {
	if name == SealedHeaderFile {
		return true
	}
	_, ok := ParseSealedArchivePart(name)
	return ok
}

// ValidSealedIndexName reports whether name is the single allowed index
// filename inside a sealed backup (__sealed|.didx).
func ValidSealedIndexName(name string) bool {
	return name == SealedIndexFile
}

// ValidateSealedDir verifies that a sealed snapshot directory contains
// seal.blob (at most 64 KiB), __sealed|.didx, contiguous archive parts
// seal-archive-0001.blob..NNNN.blob with N >= 1, and no other files.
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
			n, ok := ParseSealedArchivePart(name)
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
	return nil
}
