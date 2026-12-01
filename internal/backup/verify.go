package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type VerifyResult struct {
	SnapshotsChecked   int      `json:"snapshots_checked"`
	ChunksVerified     int      `json:"chunks_verified"`
	ChunksOK           int      `json:"chunks_ok"`
	ChunksMissing      int      `json:"chunks_missing"`
	ChunksCorrupt      int      `json:"chunks_corrupt"`
	ChunksRepaired     int      `json:"chunks_repaired"`
	ChunksUnrepairable int      `json:"chunks_unrepairable"`
	Errors             []string `json:"errors"`
}

// RepairSource fetches a chunk's raw on-disk bytes from another copy (a remote
// EBS or cloud), so verify can self-heal a missing/corrupt chunk instead of
// letting it poison every backup that references it.
type RepairSource interface {
	FetchChunk(digest string) ([]byte, error)
}

func RunVerify(datastorePath string) (*VerifyResult, error) {
	return RunVerifyWithProgress(datastorePath, nil)
}

// RunVerifyWithProgress verifies without self-healing (repair source nil).
func RunVerifyWithProgress(datastorePath string, onProgress func(cur, total int, stage string)) (*VerifyResult, error) {
	return RunVerifyWithRepair(datastorePath, nil, onProgress)
}

// RunVerifyWithRepair verifies every snapshot and, when a repair source is
// given, auto re-fetches any missing/corrupt chunk from it (self-healing).
func RunVerifyWithRepair(datastorePath string, repair RepairSource, onProgress func(cur, total int, stage string)) (*VerifyResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "scanning snapshots")

	plainStore := NewChunkStore(datastorePath)
	if !plainStore.IsInitialized() {
		return nil, fmt.Errorf("chunk store not initialized at %s", datastorePath)
	}

	// The datastore master key drives both the chunk-decryption store (for
	// encrypted snapshots) and the manifest HMAC subkey (SA-006/SA-004). Legacy
	// plaintext snapshots verify with the plainStore. We pick per-snapshot from
	// the manifest's Encrypted flag.
	// Verify only reads the key, never creates one: a new datastore must stay
	// keyless until its first backup or a restore from the cloud gives it the
	// owner's key (EBS-212). Without a key there is nothing encrypted to check,
	// and a keyed snapshot whose key is gone fails, as it should.
	// With no key on disk, check against a random key held only in memory:
	// keyed snapshots then fail, and nothing predictable can verify.
	mk, err := chunkfmt.GenerateMasterKey()
	if err != nil {
		return nil, err
	}
	if chunkfmt.MasterKeyExists(datastorePath) {
		if mk, err = chunkfmt.LoadMasterKey(datastorePath); err != nil {
			return nil, fmt.Errorf("load datastore key: %w", err)
		}
	}
	hmacKey := mk.HMACKey()
	encStore := NewChunkStore(datastorePath)
	encStore.SetEncryptionKey(mk.EncryptionKey())

	result := &VerifyResult{}
	verifiedChunks := make(map[string]bool)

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
		verifySnapshot(snapPath, plainStore, encStore, hmacKey, result, verifiedChunks, repair)
		result.SnapshotsChecked++
		report(i+1, total, "verifying snapshots")
	}

	log.Printf("[verify] complete: %d snapshots, %d verified (%d ok, %d missing, %d corrupt, %d repaired, %d unrepairable, %d errors)",
		result.SnapshotsChecked, result.ChunksVerified, result.ChunksOK, result.ChunksMissing,
		result.ChunksCorrupt, result.ChunksRepaired, result.ChunksUnrepairable, len(result.Errors))
	return result, nil
}

// checkChunk confirms a chunk is intact. The chunk store decrypts (when keyed)
// and hash-verifies the chunk against its digest; the GCM tag also fails on any
// ciphertext tampering. The `encrypted` flag no longer downgrades the check.
func checkChunk(cs *ChunkStore, digest string, _ bool) error {
	return cs.VerifyChunk(digest)
}

func verifySnapshot(snapPath string, plainStore, encStore *ChunkStore, hmacKey [32]byte, result *VerifyResult, verified map[string]bool, repair RepairSource) {
	manifest, err := chunkfmt.ReadManifest(snapPath)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, err))
		return
	}

	// Fail closed on a tampered manifest (SA-006). A signed manifest whose HMAC
	// does not verify is reported and the snapshot is not trusted further. In
	// strict mode (require_signed_manifests, EBS-126) an unsigned legacy manifest
	// is rejected here too (RR-06).
	if verr := chunkfmt.EnforceManifestSignature(manifest, hmacKey, chunkfmt.RequireSignedManifests()); verr != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("manifest signature %s: %v", snapPath, verr))
		return
	}

	encrypted := manifest.Encrypted
	// Encrypted-at-rest snapshots must be opened with the datastore key; legacy
	// plaintext snapshots use the unkeyed store.
	cs := plainStore
	if encrypted {
		cs = encStore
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
			if actualSum := hex.EncodeToString(h[:]); actualSum != mf.CSum {
				result.Errors = append(result.Errors,
					fmt.Sprintf("checksum mismatch %s: expected %s, got %s", mf.Filename, mf.CSum[:12], actualSum[:12]))
			}
		}

		name := strings.ToLower(mf.Filename)
		if !strings.HasSuffix(name, ".fidx") && !strings.HasSuffix(name, ".didx") {
			continue
		}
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
			cerr := checkChunk(cs, dig, encrypted)
			if cerr == nil {
				result.ChunksOK++
				verified[dig] = true
				continue
			}
			missing := os.IsNotExist(cerr)

			// Self-heal: re-fetch the chunk's bytes from the repair source.
			if repair != nil && tryRepair(cs, dig, encrypted, repair) {
				result.ChunksRepaired++
				result.ChunksOK++
				verified[dig] = true
				log.Printf("[verify] repaired chunk %s from remote", dig[:12])
				continue
			}

			if missing {
				result.ChunksMissing++
			} else {
				result.ChunksCorrupt++
			}
			if repair != nil {
				result.ChunksUnrepairable++
				result.Errors = append(result.Errors, fmt.Sprintf("unrepairable chunk %s: %v", dig[:12], cerr))
			} else if missing {
				result.Errors = append(result.Errors, fmt.Sprintf("missing chunk %s", dig[:12]))
			} else {
				result.Errors = append(result.Errors, fmt.Sprintf("corrupt chunk %s: %v", dig[:12], cerr))
			}
		}
	}
}

// tryRepair fetches the chunk from the repair source and replaces the local
// copy, returning true if the chunk is intact afterward. A corrupt local file
// is removed first so PutChunkRaw actually overwrites it.
func tryRepair(cs *ChunkStore, digest string, encrypted bool, repair RepairSource) bool {
	data, err := repair.FetchChunk(digest)
	if err != nil {
		log.Printf("[verify] repair fetch %s failed: %v", digest[:12], err)
		return false
	}
	_ = cs.DeleteChunk(digest) // ignore: may not exist (missing chunk)
	if _, err := cs.PutChunkRaw(digest, data); err != nil {
		log.Printf("[verify] repair store %s failed: %v", digest[:12], err)
		return false
	}
	return checkChunk(cs, digest, encrypted) == nil
}
