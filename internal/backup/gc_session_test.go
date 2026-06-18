package backup

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeActiveSessions is a test double for ActiveSessions. It models a backup
// that is in flight: it reports an oldest-start floor and a set of (possibly
// non-finalized) snapshot directories.
type fakeActiveSessions struct {
	mu        sync.Mutex
	floor     time.Time
	haveFloor bool
	snapDirs  []string
}

func (f *fakeActiveSessions) OldestActiveStart() (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.floor, f.haveFloor
}

func (f *fakeActiveSessions) ActiveSnapDirs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.snapDirs))
	copy(out, f.snapDirs)
	return out
}

// TestRunGCSafe_KeepsInFlightChunk is the EBS-107 regression: a chunk uploaded
// by a backup that has NOT yet written its index file (so it looks unreferenced)
// must survive GC. With session coordination the chunk's mtime is at/after the
// active session's start floor, so it is kept. Sabotage: passing nil for the
// active set (the pre-fix behaviour) deletes it — see the assertion comment.
func TestRunGCSafe_KeepsInFlightChunk(t *testing.T) {
	dir, cs := setupGCStore(t)

	// A finalized backup with one referenced chunk (must always survive).
	keep := putTestChunk(t, cs, "finalized-and-referenced")
	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{keep})

	// The in-flight session started "now". Its chunk is uploaded after the start
	// but its index has not landed yet, so GC sees refcount 0 for it.
	active := &fakeActiveSessions{floor: time.Now(), haveFloor: true}
	inflight := putTestChunk(t, cs, "in-flight-no-index-yet")

	result, err := RunGCSafe(dir, active, nil)
	if err != nil {
		t.Fatalf("RunGCSafe: %v", err)
	}

	if !cs.HasChunk(inflight) {
		t.Fatal("EBS-107 REGRESSION: in-flight chunk was deleted by GC")
	}
	if !cs.HasChunk(keep) {
		t.Error("referenced chunk was deleted")
	}
	if result.ChunksRemoved != 0 {
		t.Errorf("expected 0 removed (in-flight kept), got %d", result.ChunksRemoved)
	}
}

// TestRunGCSafe_KeepsChunkReferencedByActiveSnapIndex covers the second arm of
// the fix: a chunk whose index file IS already in an active (non-finalized)
// snapshot dir is protected via the active-snap-dir digest fold-in, even if the
// mtime floor would not have caught it.
func TestRunGCSafe_KeepsChunkReferencedByActiveSnapIndex(t *testing.T) {
	dir, cs := setupGCStore(t)

	d := putTestChunk(t, cs, "referenced-by-inflight-index")
	// Index written into a snapshot dir that the session manager reports as
	// active. There is no finalized manifest; the walk would see it but the
	// fold-in is the authoritative guarantee.
	snapRel := "vm/200/2026-05-02T09:00:00Z"
	writeIndexFile(t, dir, snapRel+"/disk0.fidx", []string{d})

	// floor far in the future so the mtime guard does NOT protect d — only the
	// active-snap-dir fold-in can.
	active := &fakeActiveSessions{
		floor:     time.Now().Add(1 * time.Hour),
		haveFloor: true,
		snapDirs:  []string{dir + "/" + snapRel},
	}

	if _, err := RunGCSafe(dir, active, nil); err != nil {
		t.Fatalf("RunGCSafe: %v", err)
	}
	if !cs.HasChunk(d) {
		t.Fatal("EBS-107 REGRESSION: chunk referenced by active snapshot index was deleted")
	}
}

// TestRunGCSafe_SweepsTrueOrphan confirms the fix does not make GC a no-op: a
// genuinely orphaned chunk (older than the floor, no index, no active session)
// is still collected.
func TestRunGCSafe_SweepsTrueOrphan(t *testing.T) {
	dir, cs := setupGCStore(t)

	keep := putTestChunk(t, cs, "keep-referenced")
	orphan := putTestChunk(t, cs, "true-orphan")
	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{keep})

	// Floor is in the future relative to the chunks we just wrote? No — we want
	// the orphan to be older than the floor. Set the floor to now; the chunk was
	// written a moment ago, so push the floor forward past it.
	active := &fakeActiveSessions{floor: time.Now().Add(10 * time.Second), haveFloor: true}

	result, err := RunGCSafe(dir, active, nil)
	if err != nil {
		t.Fatalf("RunGCSafe: %v", err)
	}
	if cs.HasChunk(orphan) {
		t.Error("true orphan was not collected (GC became a no-op)")
	}
	if !cs.HasChunk(keep) {
		t.Error("referenced chunk was deleted")
	}
	if result.ChunksRemoved != 1 {
		t.Errorf("expected 1 removed, got %d", result.ChunksRemoved)
	}
}

// TestRunGCSafe_RaceWithIngest runs GC concurrently with a stream of chunk
// uploads from an "in-flight backup", under -race. No chunk uploaded by the
// active session may be deleted. This is the concurrency proof for EBS-107.
func TestRunGCSafe_RaceWithIngest(t *testing.T) {
	dir, cs := setupGCStore(t)

	// Pre-existing finalized data so GC has real work + a real index to scan.
	base := putTestChunk(t, cs, "pre-existing-referenced")
	writeIndexFile(t, dir, "vm/1/2026-04-01T00:00:00Z/disk0.fidx", []string{base})

	// The active session started before any of its chunks are written.
	active := &fakeActiveSessions{floor: time.Now(), haveFloor: true}

	var (
		wg          sync.WaitGroup
		stop        atomic.Bool
		ingested    sync.Map // digest -> struct{} for chunks the session uploaded
		ingestCount atomic.Int64
	)

	// Ingest goroutine: simulates an in-flight backup writing chunks with no
	// index yet.
	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for !stop.Load() {
			d := putTestChunk(t, cs, "inflight-chunk-"+itoa(i))
			ingested.Store(d, struct{}{})
			ingestCount.Add(1)
			i++
		}
	}()

	// GC goroutine: hammer GC while ingest runs.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 0; n < 30; n++ {
			if _, err := RunGCSafe(dir, active, nil); err != nil {
				t.Errorf("RunGCSafe during race: %v", err)
				return
			}
		}
		stop.Store(true)
	}()

	wg.Wait()

	if ingestCount.Load() == 0 {
		t.Fatal("ingest goroutine wrote no chunks; race window not exercised")
	}

	// Every chunk the in-flight session uploaded must still be present.
	missing := 0
	ingested.Range(func(k, _ any) bool {
		if !cs.HasChunk(k.(string)) {
			missing++
		}
		return true
	})
	if missing > 0 {
		t.Fatalf("EBS-107 REGRESSION: GC deleted %d in-flight chunk(s) during concurrent ingest", missing)
	}
}

// itoa is a tiny dependency-free int-to-string for unique chunk content.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
