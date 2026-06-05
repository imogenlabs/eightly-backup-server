package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

type VerifyResult struct {
	SnapshotsChecked int      `json:"snapshots_checked"`
	ChunksVerified   int      `json:"chunks_verified"`
	ChunksOK         int      `json:"chunks_ok"`
	ChunksMissing    int      `json:"chunks_missing"`
	ChunksCorrupt    int      `json:"chunks_corrupt"`
	Errors           []string `json:"errors"`
}

func RunVerify(datastorePath string) (*VerifyResult, error) {
	return RunVerifyWithProgress(datastorePath, nil)
}

// RunVerifyWithProgress is RunVerify with a progress reporter (current, total,
// stage). onProgress may be nil.
func RunVerifyWithProgress(datastorePath string, onProgress func(cur, total int, stage string)) (*VerifyResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "scanning snapshots")

	cs := NewChunkStore(datastorePath)
	if !cs.IsInitialized() {
		return nil, fmt.Errorf("chunk store not initialized at %s", datastorePath)
	}

	result := &VerifyResult{}
	verifiedChunks := make(map[string]bool)

	// Collect snapshot paths first so progress is determinate.
	var snapPaths []string
	for _, typeName := range []string{"vm", "ct", "host"} {
		typePath := filepath.Join(datastorePath, typeName)
		idEntries, err := os.ReadDir(typePath)
		if err != nil {
			continue
		}
		for _, idEntry := range idEntries {
			if !idEntry.IsDir() {
				continue
			}
			groupPath := filepath.Join(typePath, idEntry.Name())
			snapEntries, err := os.ReadDir(groupPath)
			if err != nil {
				continue
			}
			for _, snapEntry := range snapEntries {
				if snapEntry.IsDir() {
					snapPaths = append(snapPaths, filepath.Join(groupPath, snapEntry.Name()))
				}
			}
		}
	}

	total := len(snapPaths)
	report(0, total, "verifying snapshots")
	for i, snapPath := range snapPaths {
		verifySnapshot(snapPath, cs, result, verifiedChunks)
		result.SnapshotsChecked++
		report(i+1, total, "verifying snapshots")
	}

	log.Printf("[verify] complete: %d snapshots, %d chunks verified (%d ok, %d missing, %d corrupt, %d errors)",
		result.SnapshotsChecked, result.ChunksVerified,
		result.ChunksOK, result.ChunksMissing, result.ChunksCorrupt, len(result.Errors))
	return result, nil
}

func verifySnapshot(snapPath string, cs *ChunkStore, result *VerifyResult, verified map[string]bool) {
	manifest, err := ReadManifest(snapPath)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, err))
		return
	}

	for _, mf := range manifest.Files {
		filePath := filepath.Join(snapPath, mf.Filename)

		data, err := os.ReadFile(filePath)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("read file %s: %v", filePath, err))
			continue
		}

		if mf.CSum != "" {
			h := sha256.Sum256(data)
			actualSum := hex.EncodeToString(h[:])
			if actualSum != mf.CSum {
				result.Errors = append(result.Errors,
					fmt.Sprintf("checksum mismatch %s: expected %s, got %s", mf.Filename, mf.CSum[:12], actualSum[:12]))
			}
		}

		name := strings.ToLower(mf.Filename)
		if strings.HasSuffix(name, ".fidx") || strings.HasSuffix(name, ".didx") {
			digests, derr := digestsFromIndexFile(filePath)
			if derr != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("read index %s: %v", mf.Filename, derr))
				continue
			}
			for _, dig := range digests {
				if verified[dig] {
					result.ChunksVerified++
					result.ChunksOK++
					continue
				}
				result.ChunksVerified++
				err := cs.VerifyChunk(dig)
				if err != nil {
					if os.IsNotExist(err) {
						result.ChunksMissing++
						result.Errors = append(result.Errors, fmt.Sprintf("missing chunk %s", dig[:12]))
					} else {
						result.ChunksCorrupt++
						result.Errors = append(result.Errors, fmt.Sprintf("corrupt chunk %s: %v", dig[:12], err))
					}
				} else {
					result.ChunksOK++
					verified[dig] = true
				}
			}
		}
	}
}
