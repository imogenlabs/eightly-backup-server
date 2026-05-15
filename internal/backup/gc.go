package backup

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

type GCResult struct {
	ChunksTotal      int    `json:"chunks_total"`
	ChunksReferenced int    `json:"chunks_referenced"`
	ChunksRemoved    int    `json:"chunks_removed"`
	BytesFreed       int64  `json:"bytes_freed"`
	BytesFreedHuman  string `json:"bytes_freed_human"`
}

func RunGC(datastorePath string) (*GCResult, error) {
	cs := NewChunkStore(datastorePath)
	if !cs.IsInitialized() {
		return nil, fmt.Errorf("chunk store not initialized at %s", datastorePath)
	}

	referenced := make(map[string]bool)
	err := filepath.WalkDir(datastorePath, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		if strings.HasSuffix(name, ".fidx") || strings.HasSuffix(name, ".didx") {
			digests := extractDigestsFromFile(path)
			for _, dig := range digests {
				referenced[dig] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk datastore: %w", err)
	}

	allDigests, err := cs.ListAllDigests()
	if err != nil {
		return nil, fmt.Errorf("list chunks: %w", err)
	}

	result := &GCResult{
		ChunksTotal:      len(allDigests),
		ChunksReferenced: len(referenced),
	}

	for _, digest := range allDigests {
		if referenced[digest] {
			continue
		}
		p, err := cs.chunkPath(digest)
		if err != nil {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		size := info.Size()
		if err := cs.DeleteChunk(digest); err != nil {
			log.Printf("[gc] failed to delete chunk %s: %v", digest[:12], err)
			continue
		}
		result.ChunksRemoved++
		result.BytesFreed += size
	}

	result.BytesFreedHuman = FormatSize(uint64(result.BytesFreed))
	log.Printf("[gc] complete: %d total, %d referenced, %d removed, %s freed",
		result.ChunksTotal, result.ChunksReferenced, result.ChunksRemoved, result.BytesFreedHuman)
	return result, nil
}

// extractDigestsFromFile reads a file and extracts anything that looks like
// a 64-character hex digest. Works with text-based index files where digests
// appear one per line or whitespace-separated.
func extractDigestsFromFile(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var digests []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		tokens := strings.Fields(line)
		for _, tok := range tokens {
			tok = strings.TrimPrefix(tok, "sha256:")
			tok = strings.ToLower(strings.TrimSpace(tok))
			if validDigest(tok) {
				digests = append(digests, tok)
			}
		}
	}
	return digests
}
