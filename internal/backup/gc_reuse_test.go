package backup

import (
	"os"
	"testing"
	"time"
)

// backdate makes a chunk look as if it was written long before any upload now
// in progress.
func backdate(t *testing.T, cs *ChunkStore, digest string) {
	t.Helper()
	p, err := cs.chunkPath(digest)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
}

// A chunk no backup refers to any more is still on disk until the next GC. An
// upload that sends it again is told "already here"; its index, the only thing
// that tells GC the chunk is in use, has not arrived yet. GC must keep it.
func TestGCKeepsAnOldChunkAnUploadIsReusing(t *testing.T) {
	dir, cs := setupGCStore(t)
	keep := putTestChunk(t, cs, "referenced")
	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{keep})

	reused := putTestChunk(t, cs, "left over from a pruned backup")
	backdate(t, cs, reused)

	active := &fakeActiveSessions{floor: time.Now(), haveFloor: true}
	if exists, err := cs.PutChunk(reused, []byte("left over from a pruned backup")); err != nil || !exists {
		t.Fatalf("PutChunk of a chunk already here = %v, %v", exists, err)
	}

	if _, err := RunGCSafe(dir, active, nil); err != nil {
		t.Fatal(err)
	}
	if !cs.HasChunk(reused) {
		t.Fatal("GC deleted a chunk the upload in progress was told it already had")
	}
}

// The upload's own "do you have these" check keeps a chunk the same way.
func TestMarkInUseKeepsAChunkFromGC(t *testing.T) {
	dir, cs := setupGCStore(t)
	reused := putTestChunk(t, cs, "asked about, not sent")
	backdate(t, cs, reused)

	started := time.Now()
	if !cs.MarkInUse(reused, started) {
		t.Fatal("MarkInUse said a chunk on disk was not there")
	}
	if _, err := RunGCSafe(dir, &fakeActiveSessions{floor: started, haveFloor: true}, nil); err != nil {
		t.Fatal(err)
	}
	if !cs.HasChunk(reused) {
		t.Fatal("GC deleted a chunk an upload had just been told it already had")
	}
	if cs.MarkInUse("00"+reused[2:], started) {
		t.Fatal("MarkInUse said a missing chunk was there")
	}
}

// GC that began with no upload active must not sweep what an upload that
// starts while it runs has written.
func TestGCKeepsChunksOfAnUploadThatStartsWhileItRuns(t *testing.T) {
	dir, cs := setupGCStore(t)
	keep := putTestChunk(t, cs, "referenced")
	writeIndexFile(t, dir, "vm/100/2026-05-01T12:00:00Z/disk0.fidx", []string{keep})

	var written string
	afterIndexScan = func() { written = putTestChunk(t, cs, "first chunk of an upload that just began") }
	defer func() { afterIndexScan = nil }()

	if _, err := RunGCSafe(dir, &fakeActiveSessions{}, nil); err != nil {
		t.Fatal(err)
	}
	if written == "" {
		t.Fatal("the hook did not run")
	}
	if !cs.HasChunk(written) {
		t.Fatal("GC deleted a chunk written by an upload that began while it ran")
	}
}

// A chunk nothing refers to, written before GC began, is still collected.
func TestGCStillSweepsAnOldUnusedChunk(t *testing.T) {
	dir, cs := setupGCStore(t)
	orphan := putTestChunk(t, cs, "nothing refers to this")
	backdate(t, cs, orphan)
	res, err := RunGCSafe(dir, &fakeActiveSessions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cs.HasChunk(orphan) || res.ChunksRemoved != 1 {
		t.Fatalf("old unused chunk not collected (removed %d)", res.ChunksRemoved)
	}
}

// An upload asks about a chunk at the very moment the sweep has judged it
// unused and is about to delete it. The answer must wait for the delete and
// then be "not here", so the upload sends the chunk; "already here" for a chunk
// that is deleted an instant later would leave the backup without it.
func TestMarkInUseWaitsForASweepThatIsDeletingTheChunk(t *testing.T) {
	dir, cs := setupGCStore(t)
	doomed := putTestChunk(t, cs, "judged unused, about to be deleted")
	backdate(t, cs, doomed)

	answer := make(chan bool, 1)
	early := false
	beforeSweepDelete = func() {
		go func() { answer <- cs.MarkInUse(doomed, time.Now()) }()
		select {
		case <-answer:
			early = true
		case <-time.After(100 * time.Millisecond):
		}
	}
	defer func() { beforeSweepDelete = nil }()

	if _, err := RunGCSafe(dir, &fakeActiveSessions{}, nil); err != nil {
		t.Fatal(err)
	}
	if early {
		t.Fatal("MarkInUse answered while the sweep was between its check and its delete")
	}
	select {
	case here := <-answer:
		if here {
			t.Fatal("MarkInUse said a chunk was here that the sweep had just deleted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MarkInUse never answered")
	}
	if cs.HasChunk(doomed) {
		t.Fatal("setup: the sweep was meant to delete the chunk")
	}
}
