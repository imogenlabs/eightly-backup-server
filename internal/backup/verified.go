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

// A scheduled verify reads only the backups it has not checked yet. What it
// has checked is kept in .ebs-verified.json beside the datastore, and in
// memory after the first load, so a verify of a datastore nothing has touched
// opens no file and an idle disk array's drives stay asleep (EBS-188).
//
// The file is a hint that lets a run skip work, never proof that a backup is
// good: every record is tied to the hash of the backup's index.json, expires
// after the job's re-verify age, and is dropped when anything about it looks
// wrong. The records are not part of the signed manifest.

const (
	verifiedFile = ".ebs-verified.json"
	// maxSkipAge caps how long a clean run is trusted to stand in for the
	// next one. On a disk array files can be damaged or removed without the
	// server knowing.
	maxSkipAge = 7 * 24 * time.Hour
	// futureSlack is how far ahead of this server's clock a record may be
	// dated before it is not believed.
	futureSlack = 5 * time.Minute
)

// verifyNow is the clock the verify records use, swappable by tests.
var verifyNow = time.Now

// VerifyOptions says how much of the datastore a verify must read.
type VerifyOptions struct {
	// ReverifyAfter is how long a passed backup is trusted before it is read
	// again. Zero means never skip.
	ReverifyAfter time.Duration
	// Full reads every chunk of every backup, whatever was verified before.
	Full bool
	// Datastore is the datastore name stamped on recorded storage checks.
	// Optional; defaults to the base name of the datastore path when empty.
	Datastore string
}

type verifiedRecord struct {
	VerifiedAt     time.Time `json:"verified_at"`
	ManifestSHA256 string    `json:"manifest_sha256"`
}

type verifiedFileData struct {
	KeyID   string                    `json:"key_id"`
	Strict  bool                      `json:"strict"`
	Records map[string]verifiedRecord `json:"records"`
}

// lastVerify is what the last run of this server process found. It is never
// written to disk: after a restart nothing is known, and the first run looks at
// every backup's index.json.
type lastVerify struct {
	clean    bool
	gen      uint64
	finished time.Time
	listed   []string
}

type verifiedState struct {
	loaded  bool
	keyID   string
	strict  bool
	records map[string]verifiedRecord
	last    *lastVerify
	dirty   bool
}

var (
	verifiedMu     sync.Mutex
	verifiedStates = map[string]*verifiedState{}
	// fullVerifyDue holds, per datastore, the latest request that its next
	// verify read everything; fullVerifyAsked numbers the requests.
	fullVerifyDue   = map[string]uint64{}
	fullVerifyAsked uint64
)

// beforeRecordRead lets a test act just before the record file is read.
var beforeRecordRead func()

func verifiedFor(datastorePath string) *verifiedState {
	key := changeKey(datastorePath)
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	v := verifiedStates[key]
	if v == nil {
		v = &verifiedState{}
		verifiedStates[key] = v
	}
	return v
}

// DropVerified forgets, in memory, what was verified on the datastore. A
// removable disk that is unplugged may be damaged or swapped before it comes
// back, so nothing said about it is kept.
func DropVerified(datastorePath string) {
	key := changeKey(datastorePath)
	verifiedMu.Lock()
	delete(verifiedStates, key)
	verifiedMu.Unlock()
}

// RequireFullVerify makes the next verify of the datastore read everything,
// whatever it was asked for. For a removable disk seen to return: what was
// verified on it before it left says nothing about it now.
func RequireFullVerify(datastorePath string) {
	key := changeKey(datastorePath)
	verifiedMu.Lock()
	fullVerifyAsked++
	fullVerifyDue[key] = fullVerifyAsked
	verifiedMu.Unlock()
}

// fullVerifyOwed returns the request for a full read that is outstanding, or
// zero when there is none.
func fullVerifyOwed(datastorePath string) uint64 {
	key := changeKey(datastorePath)
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	return fullVerifyDue[key]
}

// fullVerifyDone records that a full read has been completed. It answers
// only the request the run saw when it began: one made while the run was
// going (the disk came back half way through) is still owed.
func fullVerifyDone(datastorePath string, request uint64) {
	key := changeKey(datastorePath)
	verifiedMu.Lock()
	if fullVerifyDue[key] == request {
		delete(fullVerifyDue, key)
	}
	verifiedMu.Unlock()
}

// resetVerified forgets every record held in memory, as a restart does.
func resetVerified() {
	verifiedMu.Lock()
	verifiedStates = map[string]*verifiedState{}
	fullVerifyDue = map[string]uint64{}
	verifiedMu.Unlock()
}

// snapKey names a backup in the records: type/id/time.
func snapKey(datastorePath, snapPath string) string {
	rel, err := filepath.Rel(datastorePath, snapPath)
	if err != nil {
		return filepath.ToSlash(snapPath)
	}
	return filepath.ToSlash(rel)
}

func validRecordKey(k string) bool {
	parts := strings.Split(k, "/")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}

func validRecord(k string, r verifiedRecord, now time.Time) bool {
	if !validRecordKey(k) || r.VerifiedAt.After(now.Add(futureSlack)) {
		return false
	}
	b, err := hex.DecodeString(r.ManifestSHA256)
	return err == nil && len(b) == sha256.Size
}

// manifestKeyID names the manifest-signing key a record was made under without
// revealing it: a datastore with no key reads "none".
func manifestKeyID(hmacKey [32]byte, keyed bool) string {
	if !keyed {
		return "none"
	}
	sum := sha256.Sum256(hmacKey[:])
	return hex.EncodeToString(sum[:])[:16]
}

// open loads the records the first time a datastore is verified in this
// process, dropping every one made under another key or strictness and each
// one that looks forged or damaged. Later calls only check that the key and
// strictness have not changed.
func (v *verifiedState) open(datastorePath, keyID string, strict bool, now time.Time, full bool) {
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	if full && !v.loaded {
		// A run that reads everything uses no record, so it does not wait on
		// the file either: it starts from nothing and writes what it finds.
		v.loaded, v.keyID, v.strict = true, keyID, strict
		v.records = map[string]verifiedRecord{}
		v.dirty = true
		return
	}
	if v.loaded {
		if v.keyID != keyID || v.strict != strict {
			v.records = map[string]verifiedRecord{}
			v.last = nil
			v.dirty = true
		}
		v.keyID, v.strict = keyID, strict
		return
	}
	// The file is read with the lock released: the lock is shared by every
	// datastore, and one whose disk has stalled must not hold up the others.
	// Runs on one datastore are serialised, so nothing else loads this state.
	verifiedMu.Unlock()
	if beforeRecordRead != nil {
		beforeRecordRead()
	}
	var fd verifiedFileData
	err := readJSON(filepath.Join(datastorePath, verifiedFile), &fd)
	verifiedMu.Lock()
	v.loaded, v.keyID, v.strict = true, keyID, strict
	v.records = map[string]verifiedRecord{}
	if err != nil {
		// A hint that cannot be read is the same as no hint.
		log.Printf("[verify] %s ignored: %v", verifiedFile, err)
		v.dirty = true
		return
	}
	if fd.KeyID != keyID || fd.Strict != strict {
		v.dirty = len(fd.Records) > 0
		return
	}
	for k, r := range fd.Records {
		if validRecord(k, r, now) {
			v.records[k] = r
		} else {
			v.dirty = true
		}
	}
}

func (v *verifiedState) get(key string) (verifiedRecord, bool) {
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	r, ok := v.records[key]
	return r, ok
}

func (v *verifiedState) set(key string, r verifiedRecord) {
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	v.records[key] = r
	v.dirty = true
}

func (v *verifiedState) remove(key string) {
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	if _, ok := v.records[key]; ok {
		delete(v.records, key)
		v.dirty = true
	}
}

// clearAll drops every record. Chunks are shared between backups, so once one
// is found damaged the other backups that use it are not known to be good.
func (v *verifiedState) clearAll() {
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	if len(v.records) > 0 {
		v.records = map[string]verifiedRecord{}
		v.dirty = true
	}
}

// forgetGone drops the records of backups that are no longer listed, but only
// those whose folder is confirmed absent: a folder listing that failed says
// nothing about whether a backup is still there.
func (v *verifiedState) forgetGone(datastorePath string, listed map[string]bool) {
	verifiedMu.Lock()
	var stale []string
	for k := range v.records {
		if !listed[k] {
			stale = append(stale, k)
		}
	}
	verifiedMu.Unlock()
	for _, k := range stale {
		if _, err := os.Stat(filepath.Join(datastorePath, filepath.FromSlash(k))); errors.Is(err, fs.ErrNotExist) {
			v.remove(k)
		}
	}
}

// finishRun remembers what the run that has just ended found. It counts as
// clean only when every backup it listed has a record.
func (v *verifiedState) finishRun(clean bool, gen uint64, now time.Time, listed []string) {
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	for _, k := range listed {
		if _, ok := v.records[k]; !ok {
			clean = false
			break
		}
	}
	v.last = &lastVerify{clean: clean, gen: gen, finished: now, listed: listed}
}

// unfinished withdraws the last run's result while a new run is going.
func (v *verifiedState) unfinished() {
	verifiedMu.Lock()
	v.last = nil
	verifiedMu.Unlock()
}

// wholeRunSkip reports whether a run that is not Full has nothing to do and
// may return without opening a file on the datastore: the last run in this
// process ended clean and covered every backup it listed, nothing has been
// written since (the change counter still reads what that run read before it
// listed anything), no record has reached the re-verify age, and that run
// ended less than a week ago. It returns how many backups it stands for.
func (v *verifiedState) wholeRunSkip(now time.Time, reverify time.Duration, gen uint64, strict bool) (int, bool) {
	verifiedMu.Lock()
	defer verifiedMu.Unlock()
	if reverify <= 0 || !v.loaded || v.last == nil || !v.last.clean || v.strict != strict || v.last.gen != gen {
		return 0, false
	}
	if age := now.Sub(v.last.finished); age < 0 || age >= maxSkipAge {
		return 0, false
	}
	for _, k := range v.last.listed {
		if _, ok := v.records[k]; !ok {
			return 0, false
		}
	}
	for _, r := range v.records {
		if now.Sub(r.VerifiedAt) >= reverify {
			return 0, false
		}
	}
	return len(v.last.listed), true
}

// save writes the records when they changed. A failure is only logged: the
// records are a hint, and the worst a lost one costs is one more full read.
func (v *verifiedState) save(datastorePath string) {
	verifiedMu.Lock()
	if !v.dirty {
		verifiedMu.Unlock()
		return
	}
	// A copy is written with the lock released, for the same reason the file
	// is read that way: a stalled disk must not hold up other datastores.
	records := make(map[string]verifiedRecord, len(v.records))
	for k, r := range v.records {
		records[k] = r
	}
	fd := verifiedFileData{KeyID: v.keyID, Strict: v.strict, Records: records}
	v.dirty = false
	verifiedMu.Unlock()
	if err := writeJSON(filepath.Join(datastorePath, verifiedFile), fd); err != nil {
		log.Printf("[verify] could not save %s: %v", verifiedFile, err)
		verifiedMu.Lock()
		v.dirty = true
		verifiedMu.Unlock()
	}
}

// indexFilesProblem is what a cheap look (no read) finds wrong with a backup
// that is about to be skipped as already verified: an index file its manifest
// names that is gone or a different size, as when an array disk has failed. ok
// is false when the manifest cannot be read, in which case the backup is
// verified in full instead.
func indexFilesProblem(snapPath string, manifestFile *os.File) (problem string, ok bool) {
	if _, err := manifestFile.Seek(0, io.SeekStart); err != nil {
		return "", false
	}
	errProblem := errors.New("index problem")
	var found string
	_, _, err := chunkfmt.StreamManifestReader(manifestFile, func(mf chunkfmt.ManifestFile) error {
		if strings.EqualFold(mf.Filename, "index.json") {
			return nil
		}
		fi, serr := os.Stat(filepath.Join(snapPath, mf.Filename))
		if serr != nil {
			found = fmt.Sprintf("backup file %s of %s is no longer there: %v", mf.Filename, snapPath, serr)
			return errProblem
		}
		if fi.Size() != mf.Size {
			found = fmt.Sprintf("backup file %s of %s is %d bytes, the manifest says %d", mf.Filename, snapPath, fi.Size(), mf.Size)
			return errProblem
		}
		return nil
	})
	if errors.Is(err, errProblem) {
		return found, true
	}
	if err != nil {
		return "", false
	}
	return "", true
}

// listSnapshots lists every backup folder of the datastore. complete is false
// when a folder could not be listed for any reason but not existing.
func listSnapshots(datastorePath string) (paths []string, complete bool) {
	complete = true
	for _, typeName := range []string{"vm", "ct", "host"} {
		typePath := filepath.Join(datastorePath, typeName)
		idEntries, err := os.ReadDir(typePath)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				complete = false
			}
			continue
		}
		for _, idEntry := range idEntries {
			if !idEntry.IsDir() {
				continue
			}
			groupPath := filepath.Join(typePath, idEntry.Name())
			snapEntries, err := os.ReadDir(groupPath)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					complete = false
				}
				continue
			}
			for _, snapEntry := range snapEntries {
				if snapEntry.IsDir() {
					paths = append(paths, filepath.Join(groupPath, snapEntry.Name()))
				}
			}
		}
	}
	return paths, complete
}
