package backup

import (
	"path/filepath"
	"sync"
	"time"
)

// A per-datastore counter of everything that could give the built-in cleanup
// something to do: a chunk written, a backup started, finished, removed or
// pulled, a retention or option changed. It lives in memory only. When it has
// not moved since a cleanup that left nothing behind, the next cleanup would
// find nothing either, so the scheduler skips it without opening a file on the
// datastore, and an idle array's drives stay asleep (EBS-189).
//
// After a restart there is no record of a clean pass, so the first cleanup
// always runs in full.

// maxCleanAge caps how long a clean pass is trusted. On a disk array files can
// be removed or moved through the share without the server knowing.
const maxCleanAge = 7 * 24 * time.Hour

type cleanMark struct {
	gen uint64
	at  time.Time
}

var (
	changesMu   sync.Mutex
	changes     = map[string]uint64{}
	cleanMarks  = map[string]cleanMark{}
	skipNotes   = map[string]bool{} // a scheduled pass was skipped on the current clean mark
	changeKeys  sync.Map            // datastore path as given -> its real path
	changeClock = time.Now
)

// changeKey is the datastore's real path, so two spellings of one folder
// share a counter (as lockVerify does).
func changeKey(datastorePath string) string {
	if k, ok := changeKeys.Load(datastorePath); ok {
		return k.(string)
	}
	key := realPath(datastorePath)
	if _, err := filepath.EvalSymlinks(key); err == nil {
		// Cached only once the folder exists: before that the real path
		// cannot be known.
		changeKeys.Store(datastorePath, key)
	}
	return key
}

// realPath is p made absolute with symbolic links resolved, or as close as
// can be had when it does not exist yet.
func realPath(p string) string {
	p = filepath.Clean(p)
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	return p
}

// MarkChanged records that the datastore now holds something a cleanup has
// not seen. Call it before the change is made on disk, so a change that fails
// part-way still counts.
func MarkChanged(datastorePath string) {
	key := changeKey(datastorePath)
	changesMu.Lock()
	changes[key]++
	changesMu.Unlock()
}

// ChangeGeneration is the counter's current value. It only ever grows while
// the server runs; compare two readings to learn whether anything changed
// between them.
func ChangeGeneration(datastorePath string) uint64 {
	key := changeKey(datastorePath)
	changesMu.Lock()
	defer changesMu.Unlock()
	return changes[key]
}

// markClean records that a built-in cleanup which began at generation gen
// left nothing to do. It is dropped if anything changed while the pass ran.
func markClean(datastorePath string, gen uint64) {
	key := changeKey(datastorePath)
	changesMu.Lock()
	defer changesMu.Unlock()
	delete(skipNotes, key)
	if changes[key] != gen {
		delete(cleanMarks, key)
		return
	}
	cleanMarks[key] = cleanMark{gen: gen, at: changeClock()}
}

func clearClean(datastorePath string) {
	key := changeKey(datastorePath)
	changesMu.Lock()
	delete(cleanMarks, key)
	delete(skipNotes, key)
	changesMu.Unlock()
}

// NoteSkipped records, in memory only, that a scheduled cleanup was skipped
// because the datastore was clean. Nothing is written to the datastore: the
// point of skipping is to leave its drives alone.
func NoteSkipped(datastorePath string) {
	key := changeKey(datastorePath)
	changesMu.Lock()
	skipNotes[key] = true
	changesMu.Unlock()
}

// SkippedSince reports when the datastore was last found clean, if a
// scheduled cleanup has been skipped since and nothing has changed after.
func SkippedSince(datastorePath string) (time.Time, bool) {
	key := changeKey(datastorePath)
	changesMu.Lock()
	skipped := skipNotes[key]
	changesMu.Unlock()
	if !skipped {
		return time.Time{}, false
	}
	return CleanSince(datastorePath)
}

// CleanSince reports when the last built-in cleanup left the datastore with
// nothing to do, if nothing has changed since and that was less than a week
// ago. While it reports true, another built-in cleanup would do nothing.
func CleanSince(datastorePath string) (time.Time, bool) {
	key := changeKey(datastorePath)
	changesMu.Lock()
	defer changesMu.Unlock()
	m, ok := cleanMarks[key]
	if !ok || changes[key] != m.gen || changeClock().Sub(m.at) >= maxCleanAge {
		return time.Time{}, false
	}
	return m.at, true
}

// resetChanges forgets every counter and mark, as a restart does.
func resetChanges() {
	changesMu.Lock()
	changes = map[string]uint64{}
	cleanMarks = map[string]cleanMark{}
	skipNotes = map[string]bool{}
	changesMu.Unlock()
	changeKeys = sync.Map{}
}
