package backup

import (
	"path/filepath"
	"sync"
)

// One lock per datastore for the jobs that write chunks outside an upload
// session (pull sync) and the one that collects them (GC, cleanup). A pull sync
// is not an ActiveSession, so without this GC could rebuild the index after a
// sync wrote a chunk but before it published the snapshot that references it,
// and sweep the chunk.
var (
	storeLocksMu sync.Mutex
	storeLocks   = map[string]*sync.Mutex{}
)

// LockStore blocks until no other sync or collection is running on the
// datastore and returns the function that releases it.
func LockStore(datastorePath string) func() {
	key := filepath.Clean(datastorePath)
	storeLocksMu.Lock()
	m := storeLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		storeLocks[key] = m
	}
	storeLocksMu.Unlock()
	m.Lock()
	return m.Unlock
}
