package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type VerifyResult struct {
	SnapshotsChecked   int `json:"snapshots_checked"`
	ChunksVerified     int `json:"chunks_verified"`
	ChunksOK           int `json:"chunks_ok"`
	ChunksMissing      int `json:"chunks_missing"`
	ChunksCorrupt      int `json:"chunks_corrupt"`
	ChunksRepaired     int `json:"chunks_repaired"`
	ChunksUnrepairable int `json:"chunks_unrepairable"`
	// SnapshotsSkipped counts backups not checked because they were still
	// uploading or were removed (by prune) while verify ran. Verify runs
	// alongside prune, GC and cloud copies, instead of holding them
	// up for hours on a big datastore.
	SnapshotsSkipped int      `json:"snapshots_skipped,omitempty"`
	Errors           []string `json:"errors"`
}

// beforeSnapshotVerify lets a test act between verify listing a backup and
// checking it.
var beforeSnapshotVerify func(snapPath string)

// RepairSource fetches a chunk's plain contents from another copy (a second
// Eight.ly Backup Server), so verify can self-heal a missing or corrupt chunk
// instead of letting it poison every backup that references it. The contents
// are checked against the digest and sealed with this datastore's own key: the
// other copy's on-disk bytes are sealed with its key, which this one cannot
// open (EBS-216).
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
	return RunVerifyWithSessions(datastorePath, repair, nil, onProgress)
}

// RunVerifyWithSessions is RunVerifyWithRepair that also knows the uploads in
// progress, so a long upload whose folder has no index.json yet is never
// reported as a damaged backup, as prune already does (RunPruneSafe).
func RunVerifyWithSessions(datastorePath string, repair RepairSource, active ActiveSessions, onProgress func(cur, total int, stage string)) (*VerifyResult, error) {
	// One verify per datastore at a time: two could otherwise both repair the
	// same chunk, one deleting the copy the other has just put back. This is a
	// lock of its own, so verify still never holds up GC, prune or a cloud copy.
	defer lockVerify(datastorePath)()
	// Read when a folder is judged, not once at the start: an upload can begin
	// while a long verify runs.
	isUploading := func(dir string) bool {
		if active == nil {
			return false
		}
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
		dir = filepath.Clean(dir)
		for _, d := range active.ActiveSnapDirs() {
			if abs, err := filepath.Abs(d); err == nil {
				d = abs
			}
			if filepath.Clean(d) == dir {
				return true
			}
		}
		return false
	}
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
	// keyed is decided with the load, once: a key created meanwhile by a
	// backup is not the random one held here, and nothing may be sealed with
	// that.
	keyed := false
	if chunkfmt.MasterKeyExists(datastorePath) {
		if mk, err = chunkfmt.LoadMasterKey(datastorePath); err != nil {
			return nil, fmt.Errorf("load datastore key: %w", err)
		}
		keyed = true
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
		report(i, total, "verifying snapshots")
		manifestPath := filepath.Join(snapPath, "index.json")
		if _, err := os.Stat(manifestPath); errors.Is(err, fs.ErrNotExist) {
			// A folder with no index.json that is gone, or was touched within the
			// time an upload may take (prune's abandonedAfter), is an upload in
			// progress or a backup just pruned: skipped. One older than that is a
			// backup that lost its manifest, and cannot be restored: reported.
			// Judged by its files' times, not the folder's: deleting index.json
			// changes the folder's time and would hide the damage for a day.
			if fi, serr := os.Stat(snapPath); serr != nil || !fi.IsDir() || isUploading(snapPath) || time.Since(newestFileMtime(snapPath)) <= abandonedAfter {
				result.SnapshotsSkipped++
				continue
			}
			result.SnapshotsChecked++
			result.Errors = append(result.Errors, fmt.Sprintf("missing manifest %s: the backup has no index.json and cannot be restored", snapPath))
			continue
		} else if err != nil {
			// A backup that exists but cannot be read is reported, never skipped.
			result.SnapshotsChecked++
			result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, err))
			continue
		}
		if beforeSnapshotVerify != nil {
			beforeSnapshotVerify(snapPath)
		}
		one := &VerifyResult{}
		verifySnapshot(snapPath, plainStore, encStore, keyed, hmacKey, one, verifiedChunks, repair)
		if _, err := os.Stat(snapPath); errors.Is(err, fs.ErrNotExist) {
			// Pruned while it was being read (prune removes a whole backup in
			// one rename): what it reported is about a backup that no longer
			// exists, not damage. A backup that is still there but lost its
			// index.json is reported below like any other damage.
			result.SnapshotsSkipped++
			continue
		}
		result.SnapshotsChecked++
		result.ChunksVerified += one.ChunksVerified
		result.ChunksOK += one.ChunksOK
		result.ChunksMissing += one.ChunksMissing
		result.ChunksCorrupt += one.ChunksCorrupt
		result.ChunksRepaired += one.ChunksRepaired
		result.ChunksUnrepairable += one.ChunksUnrepairable
		result.Errors = append(result.Errors, one.Errors...)
	}
	report(total, total, "verifying snapshots")

	log.Printf("[verify] complete: %d snapshots, %d verified (%d ok, %d missing, %d corrupt, %d repaired, %d unrepairable, %d errors), %d skipped (uploading or removed while verifying)",
		result.SnapshotsChecked, result.ChunksVerified, result.ChunksOK, result.ChunksMissing,
		result.ChunksCorrupt, result.ChunksRepaired, result.ChunksUnrepairable, len(result.Errors), result.SnapshotsSkipped)
	return result, nil
}

// checkChunk confirms a chunk is intact. The chunk store decrypts (when keyed)
// and hash-verifies the chunk against its digest; the GCM tag also fails on any
// ciphertext tampering. The `encrypted` flag no longer downgrades the check.
func checkChunk(cs *ChunkStore, digest string, _ bool) error {
	return cs.VerifyChunk(digest)
}

// A chunk has one file, shared by every snapshot that uses it. With a key on
// disk its canonical form is sealed with that key, which every reader here
// uses; an older unencrypted snapshot also accepts that form, so a chunk once
// re-sealed (by a pull or a repair) never flips back. Repairs always store the
// canonical form.
func verifySnapshot(snapPath string, plainStore, encStore *ChunkStore, keyed bool, hmacKey [32]byte, result *VerifyResult, verified map[string]bool, repair RepairSource) {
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
			if cerr != nil && !encrypted && keyed && checkChunk(encStore, dig, true) == nil {
				cerr = nil
			}
			if cerr == nil {
				result.ChunksOK++
				verified[dig] = true
				continue
			}
			missing := os.IsNotExist(cerr)

			// Self-heal: re-fetch the chunk's bytes from the repair source.
			repairCS, repairSealed := plainStore, false
			if keyed {
				repairCS, repairSealed = encStore, true
			}
			if repair != nil && tryRepair(repairCS, dig, repairSealed, repair) {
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

// tryRepair fetches the chunk's plain contents from the repair source, checks
// them against the digest, and stores them sealed with this datastore's key,
// returning true if the chunk is intact afterward. The local copy is removed
// only once good contents are in hand.
func tryRepair(cs *ChunkStore, digest string, encrypted bool, repair RepairSource) bool {
	data, err := repair.FetchChunk(digest)
	if err != nil {
		log.Printf("[verify] repair fetch %s failed: %v", digest[:12], err)
		return false
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != digest {
		log.Printf("[verify] repair source sent the wrong contents for %s", digest[:12])
		return false
	}
	// A verify that began without a key repairs unsealed, and only while the
	// datastore still has no key: a key made meanwhile means an unsealed copy
	// is no longer the right form, and none can appear during the write.
	if !encrypted && cs.encKey == nil {
		var err error
		if !chunkfmt.WithoutKey(cs.basePath, func() { err = cs.ReplaceChunk(digest, data) }) {
			log.Printf("[verify] chunk %s left for the next verify: the datastore was given a key during this one", digest[:12])
			return false
		}
		if err != nil {
			log.Printf("[verify] repair store %s failed: %v", digest[:12], err)
			return false
		}
		return checkChunk(cs, digest, encrypted) == nil
	}
	if err := cs.ReplaceChunk(digest, data); err != nil {
		log.Printf("[verify] repair store %s failed: %v", digest[:12], err)
		return false
	}
	return checkChunk(cs, digest, encrypted) == nil
}

// newestFileMtime is the newest modification time of the files in dir, or the
// folder's own time when it holds no files (an upload that has just begun).
func newestFileMtime(dir string) time.Time {
	var newest time.Time
	filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	if newest.IsZero() {
		if info, err := os.Stat(dir); err == nil {
			newest = info.ModTime()
		}
	}
	return newest
}

var (
	verifyLocksMu sync.Mutex
	verifyLocks   = map[string]*sync.Mutex{}
)

// lockVerify serializes verifies of one datastore and returns the unlock.
func lockVerify(datastorePath string) func() {
	// The datastore's real path, so two spellings of one folder share a lock.
	key := filepath.Clean(datastorePath)
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	if real, err := filepath.EvalSymlinks(key); err == nil {
		key = real
	}
	verifyLocksMu.Lock()
	m := verifyLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		verifyLocks[key] = m
	}
	verifyLocksMu.Unlock()
	m.Lock()
	return m.Unlock
}
