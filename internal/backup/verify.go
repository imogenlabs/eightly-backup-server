package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	SnapshotsSkipped int `json:"snapshots_skipped,omitempty"`
	// SnapshotsAlreadyVerified counts backups a run left unread because they
	// passed an earlier verify, have not changed since and are not yet due to
	// be checked again (EBS-188).
	SnapshotsAlreadyVerified int `json:"snapshots_already_verified"`
	// SkippedWhole is set when the run found nothing changed and nothing due
	// and so opened no file on the datastore.
	SkippedWhole bool     `json:"-"`
	Errors       []string `json:"errors"`
}

// chunkChecked lets a test see every chunk verify reads.
var chunkChecked func(digest string)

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

// RunVerify and the two wrappers after it read everything, as a verify by hand
// does. A scheduled verify calls RunVerifyWithSessions with its own options.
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
	return RunVerifyWithSessions(datastorePath, repair, nil, VerifyOptions{Full: true}, onProgress)
}

// RunVerifyWithSessions is RunVerifyWithRepair that also knows the uploads in
// progress, so a long upload whose folder has no index.json yet is never
// reported as a damaged backup, as prune already does (RunPruneSafe). Unless
// opts.Full is set, backups that passed an earlier verify and have not changed
// are not read again before opts.ReverifyAfter has passed.
func RunVerifyWithSessions(datastorePath string, repair RepairSource, active ActiveSessions, opts VerifyOptions, onProgress func(cur, total int, stage string)) (*VerifyResult, error) {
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

	// Read before anything is listed: a backup that finishes while this run
	// is going moves the counter, so the run is not taken as covering it.
	gen := ChangeGeneration(datastorePath)
	strict := chunkfmt.RequireSignedManifests()
	vs := verifiedFor(datastorePath)
	// A removable disk that has come back may have been damaged or swapped
	// while it was away: the first run after it returns reads everything.
	fullRequest := fullVerifyOwed(datastorePath)
	if fullRequest != 0 {
		opts.Full = true
	}
	if !opts.Full {
		if n, ok := vs.wholeRunSkip(verifyNow(), opts.ReverifyAfter, gen, strict); ok {
			report(0, 0, "nothing new to verify")
			log.Printf("[verify] skipped: nothing changed since the last clean run, %d backups already verified", n)
			return &VerifyResult{SnapshotsAlreadyVerified: n, SkippedWhole: true}, nil
		}
	}
	// From here the run is a real one. Until it finishes clean, the last
	// clean result no longer stands: a run that stops early with an error
	// must not be followed by one that skips the datastore unread.
	vs.unfinished()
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
	vs.open(datastorePath, manifestKeyID(hmacKey, keyed), strict, verifyNow(), opts.Full)
	encStore := NewChunkStore(datastorePath)
	encStore.SetEncryptionKey(mk.EncryptionKey())

	result := &VerifyResult{}
	verifiedChunks := make(map[string]bool)

	snapPaths, listedAll := listSnapshots(datastorePath)
	listed := make([]string, len(snapPaths))
	listedSet := make(map[string]bool, len(snapPaths))
	for i, p := range snapPaths {
		listed[i] = snapKey(datastorePath, p)
		listedSet[listed[i]] = true
	}
	gone := func(p string) bool {
		_, err := os.Stat(p)
		return errors.Is(err, fs.ErrNotExist)
	}

	dsName := opts.Datastore
	if dsName == "" {
		dsName = filepath.Base(datastorePath)
	}
	// damagedInRemoved is set when a backup removed while it was being read
	// had already shown a damaged chunk.
	damagedInRemoved := false
	// Storage checks are saved in batches: one history rewrite per batch, not
	// one per backup.
	checks := &storageCheckBatch{datastorePath: datastorePath}
	defer checks.flush()
	total := len(snapPaths)
	report(0, total, "verifying snapshots")
	for i, snapPath := range snapPaths {
		report(i, total, "verifying snapshots")
		key := listed[i]
		manifestPath := filepath.Join(snapPath, "index.json")
		if _, err := os.Stat(manifestPath); errors.Is(err, fs.ErrNotExist) {
			vs.remove(key)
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
			vs.remove(key)
			result.SnapshotsChecked++
			result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, err))
			continue
		}
		if beforeSnapshotVerify != nil {
			beforeSnapshotVerify(snapPath)
		}
		// Open index.json once so the hash that ties a record to this exact
		// backup and the streaming verification read the same file descriptor
		// in O(1) RAM.
		manifestFile, rerr := os.Open(manifestPath)
		if rerr != nil {
			vs.remove(key)
			if gone(snapPath) {
				result.SnapshotsSkipped++ // pruned while verify was on its way to it
				continue
			}
			result.SnapshotsChecked++
			result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, rerr))
			continue
		}
		manifestHash, herr := hashReaderSHA256(manifestFile)
		if herr != nil {
			manifestFile.Close()
			vs.remove(key)
			if gone(snapPath) {
				result.SnapshotsSkipped++
				continue
			}
			result.SnapshotsChecked++
			result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, herr))
			continue
		}
		if !opts.Full && opts.ReverifyAfter > 0 {
			rec, ok := vs.get(key)
			if ok && rec.ManifestSHA256 == manifestHash && verifyNow().Sub(rec.VerifiedAt) < opts.ReverifyAfter {
				if problem, readable := indexFilesProblem(snapPath, manifestFile); readable {
					manifestFile.Close()
					if problem != "" {
						vs.remove(key)
						result.SnapshotsChecked++
						result.Errors = append(result.Errors, problem)
						checks.add(storageCheckRecord(dsName, key, manifestHash, 0, &VerifyResult{Errors: []string{problem}}))
						continue
					}
					result.SnapshotsAlreadyVerified++
					continue
				}
			}
		}
		snapStart := time.Now()
		one := &VerifyResult{}
		verifySnapshot(snapPath, manifestFile, plainStore, encStore, keyed, hmacKey, one, verifiedChunks, repair)
		manifestFile.Close()
		if gone(snapPath) {
			// Pruned while it was being read (prune removes a whole backup in
			// one rename): what it reported is about a backup that no longer
			// exists, not damage. A backup that is still there but lost its
			// index.json is reported below like any other damage.
			// One thing it found does outlive it: a chunk whose bytes on disk
			// were wrong (or had to be fetched again) is shared with other
			// backups. A chunk merely missing may have been collected with
			// the backup, so that is not counted.
			if one.ChunksCorrupt > 0 || one.ChunksRepaired > 0 {
				damagedInRemoved = true
			}
			vs.remove(key)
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
		if len(one.Errors) == 0 {
			vs.set(key, verifiedRecord{VerifiedAt: verifyNow(), ManifestSHA256: manifestHash})
		} else {
			vs.remove(key)
		}
		checks.add(storageCheckRecord(dsName, key, manifestHash, time.Since(snapStart), one))
	}
	report(total, total, "verifying snapshots")

	// Chunks are shared between backups, so one that is missing, corrupt or
	// beyond repair puts every other backup that uses it in doubt: no record
	// stays, and the next run reads everything.
	// A chunk that had to be repaired was damaged on disk all the same: the
	// disk is not to be trusted with what it has not just been asked for.
	damaged := damagedInRemoved || result.ChunksMissing > 0 || result.ChunksCorrupt > 0 || result.ChunksUnrepairable > 0 || result.ChunksRepaired > 0
	if damaged {
		vs.clearAll()
	} else {
		vs.forgetGone(datastorePath, listedSet)
	}
	vs.finishRun(listedAll && !damaged && len(result.Errors) == 0 && result.SnapshotsSkipped == 0, gen, verifyNow(), listed)
	if opts.Full && listedAll {
		fullVerifyDone(datastorePath, fullRequest)
	}
	vs.save(datastorePath)

	log.Printf("[verify] complete: %d snapshots, %d verified (%d ok, %d missing, %d corrupt, %d repaired, %d unrepairable, %d errors), %d already verified, %d skipped (uploading or removed while verifying)",
		result.SnapshotsChecked, result.ChunksVerified, result.ChunksOK, result.ChunksMissing,
		result.ChunksCorrupt, result.ChunksRepaired, result.ChunksUnrepairable, len(result.Errors),
		result.SnapshotsAlreadyVerified, result.SnapshotsSkipped)
	return result, nil
}

// checkChunk confirms a chunk is intact. The chunk store decrypts (when keyed)
// and hash-verifies the chunk against its digest; the GCM tag also fails on any
// ciphertext tampering. The `encrypted` flag no longer downgrades the check.
func checkChunk(cs *ChunkStore, digest string, _ bool) error {
	if chunkChecked != nil {
		chunkChecked(digest)
	}
	return cs.VerifyChunk(digest)
}

// hashReaderSHA256 computes the lowercase hex SHA-256 of r in O(1) RAM.
func hashReaderSHA256(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashFileSHA256 computes the lowercase hex SHA-256 of the file at path in O(1) RAM.
func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return hashReaderSHA256(f)
}

// A chunk has one file, shared by every snapshot that uses it. With a key on
// disk its canonical form is sealed with that key, which every reader here
// uses; an older unencrypted snapshot also accepts that form, so a chunk once
// re-sealed (by a pull or a repair) never flips back. Repairs always store the
// canonical form.
func verifySnapshot(snapPath string, manifestFile *os.File, plainStore, encStore *ChunkStore, keyed bool, hmacKey [32]byte, result *VerifyResult, verified map[string]bool, repair RepairSource) {
	if _, err := manifestFile.Seek(0, io.SeekStart); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, err))
		return
	}
	manifest, filesNonNull, err := chunkfmt.StreamManifestReader(manifestFile, nil)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, err))
		return
	}

	// Fail closed on a tampered manifest (SA-006). A signed manifest whose HMAC
	// does not verify is reported and the snapshot is not trusted further. In
	// strict mode (require_signed_manifests, EBS-126) an unsigned legacy manifest
	// is rejected here too (RR-06).
	iterFiles := func(emit func(chunkfmt.ManifestFile) error) error {
		if _, serr := manifestFile.Seek(0, io.SeekStart); serr != nil {
			return serr
		}
		_, _, rerr := chunkfmt.StreamManifestReader(manifestFile, emit)
		return rerr
	}
	if verr := chunkfmt.EnforceManifestSignatureStream(manifest, filesNonNull, iterFiles, hmacKey, chunkfmt.RequireSignedManifests()); verr != nil {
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

	if _, err := manifestFile.Seek(0, io.SeekStart); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, err))
		return
	}
	_, _, streamErr := chunkfmt.StreamManifestReader(manifestFile, func(mf chunkfmt.ManifestFile) error {
		filePath := filepath.Join(snapPath, mf.Filename)

		actualSum, err := hashFileSHA256(filePath)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("read file %s: %v", filePath, err))
			return nil
		}

		if mf.CSum != "" && actualSum != mf.CSum {
			result.Errors = append(result.Errors,
				fmt.Sprintf("checksum mismatch %s: expected %s, got %s", mf.Filename, mf.CSum[:12], actualSum[:12]))
		}

		name := strings.ToLower(mf.Filename)
		if !strings.HasSuffix(name, ".fidx") && !strings.HasSuffix(name, ".didx") {
			return nil
		}
		derr := streamDigestsFromIndexFile(filePath, func(dig string) error {
			if verified[dig] {
				result.ChunksVerified++
				result.ChunksOK++
				return nil
			}
			result.ChunksVerified++
			cerr := checkChunk(cs, dig, encrypted)
			if cerr != nil && !encrypted && keyed && checkChunk(encStore, dig, true) == nil {
				cerr = nil
			}
			if cerr == nil {
				result.ChunksOK++
				verified[dig] = true
				return nil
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
				return nil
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
			return nil
		})
		if derr != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("read index %s: %v", mf.Filename, derr))
		}
		return nil
	})
	if streamErr != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("read manifest %s: %v", snapPath, streamErr))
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

// storageCheckRecord builds the storage CheckRecord for a backup verify just
// finished checking (passed or failed). Saving it is left to storageCheckBatch,
// whose errors are logged, never fatal, so bookkeeping never fails a verify.
func storageCheckRecord(dsName, key, manifestHash string, dur time.Duration, one *VerifyResult) *CheckRecord {
	parts := strings.Split(key, "/")
	if len(parts) != 3 {
		return nil
	}
	outcome := CheckOutcomeAllCameBack
	var summary string
	if len(one.Errors) > 0 {
		outcome = CheckOutcomeFailed
		switch {
		case one.ChunksMissing > 0 || one.ChunksCorrupt > 0:
			summary = fmt.Sprintf("storage check failed: %d missing, %d corrupt chunk(s)", one.ChunksMissing, one.ChunksCorrupt)
		default:
			summary = fmt.Sprintf("storage check failed: %d error(s)", len(one.Errors))
		}
	} else if one.ChunksRepaired > 0 {
		summary = fmt.Sprintf("all %d chunk(s) present and intact (%d repaired)", one.ChunksVerified, one.ChunksRepaired)
	} else {
		summary = fmt.Sprintf("all %d chunk(s) present and intact", one.ChunksVerified)
	}
	ms := dur.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	return &CheckRecord{
		Datastore:      dsName,
		BackupType:     parts[0],
		BackupID:       parts[1],
		BackupTime:     parts[2],
		ManifestSHA256: manifestHash,
		Kind:           CheckKindStorage,
		Reporter:       "server",
		DurationMS:     ms,
		Outcome:        outcome,
		FailedCount:    int64(len(one.Errors)),
		Summary:        summary,
	}
}

// storageCheckBatch collects verify's storage checks and saves them together.
type storageCheckBatch struct {
	datastorePath string
	recs          []CheckRecord
}

const storageCheckBatchSize = 500

func (b *storageCheckBatch) add(rec *CheckRecord) {
	if rec == nil {
		return
	}
	rec.ReceivedAt = checksNow().UTC() // when this backup's check finished
	b.recs = append(b.recs, *rec)
	// A failure is saved at once, so readiness sees it while verify goes on.
	if rec.Outcome != CheckOutcomeAllCameBack || len(b.recs) >= storageCheckBatchSize {
		b.flush()
	}
}

func (b *storageCheckBatch) flush() {
	if len(b.recs) == 0 {
		return
	}
	if err := RecordChecks(b.datastorePath, b.recs); err != nil {
		log.Printf("[verify] could not record storage checks: %v", err)
	}
	b.recs = nil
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
