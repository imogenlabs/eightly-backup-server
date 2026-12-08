package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// leftover writes a folder an upload or a pull died in: an index file naming
// one chunk and no index.json, last touched age ago. It returns the folder
// and the chunk.
func leftover(t *testing.T, dir string, cs *ChunkStore, rel, content string, age time.Duration) (string, string) {
	t.Helper()
	chunk := putTestChunk(t, cs, content)
	backdate(t, cs, chunk)
	writeIndexFile(t, dir, rel+"/data.didx", []string{chunk})
	folder := filepath.Join(dir, filepath.FromSlash(rel))
	old := time.Now().Add(-age)
	filepath.WalkDir(folder, func(p string, _ os.DirEntry, _ error) error {
		os.Chtimes(p, old, old)
		return nil
	})
	return folder, chunk
}

func gone(p string) bool {
	_, err := os.Stat(p)
	return os.IsNotExist(err)
}

// EBS-219 AC1 and AC3. The stand-alone agent sends no retention, so its group
// was never looked at and an upload that died half way stayed for good, its
// chunks with it. Now the folder goes and its chunks are freed in the same
// pass, and the group's finished backups are all kept.
func TestCleanupRemovesADeadUploadInAGroupWithNoRetention(t *testing.T) {
	dir, cs := inventoryStore(t)
	first, firstChunk := publish(t, dir, cs, "host/laptop/2026-05-01T10:00:00Z", "first")
	second, _ := publish(t, dir, cs, "host/laptop/2026-05-02T10:00:00Z", "second")
	dead, deadChunk := leftover(t, dir, cs, "host/laptop/2026-05-03T10:00:00Z", "dead", 25*time.Hour)

	rep := cleanup(t, dir, nil)

	if !gone(dead) {
		t.Fatal("a day-old unfinished upload in a group with no retention was kept")
	}
	if cs.HasChunk(deadChunk) {
		t.Fatal("the dead upload's chunk was not freed in the same pass")
	}
	if gone(first) || gone(second) || !cs.HasChunk(firstChunk) {
		t.Fatal("a finished backup in a group with no retention was removed")
	}
	if rep.UnfinishedRemoved != 1 || rep.SnapshotsRemoved != 0 {
		t.Fatalf("report: unfinished %d, backups %d", rep.UnfinishedRemoved, rep.SnapshotsRemoved)
	}
	mustClean(t, dir, true, "after a pass that removed the leftover")
}

// EBS-219 AC2. Too young, or owned by an upload still running: kept, and the
// pass is not the last word, so the next one looks again.
func TestCleanupKeepsAYoungOrLiveUploadInAGroupWithNoRetention(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/laptop/2026-05-01T10:00:00Z", "first")
	young, youngChunk := leftover(t, dir, cs, "host/laptop/2026-05-02T10:00:00Z", "young", time.Hour)

	rep := cleanup(t, dir, nil)
	if gone(young) || !cs.HasChunk(youngChunk) {
		t.Fatal("an unfinished upload less than a day old was removed")
	}
	if rep.UnfinishedRemoved != 0 {
		t.Fatalf("report: unfinished %d", rep.UnfinishedRemoved)
	}
	mustClean(t, dir, false, "with an unfinished upload still too young to remove")

	live, liveChunk := leftover(t, dir, cs, "host/desk/2026-05-02T10:00:00Z", "live", 25*time.Hour)
	cleanup(t, dir, &fakeActiveSessions{snapDirs: []string{live}})
	if gone(live) || !cs.HasChunk(liveChunk) {
		t.Fatal("an upload a live session owns was removed")
	}
}

// EBS-219 AC4. A pull the server did not survive leaves its staging folder,
// and the index files in it kept their chunks through every collection.
func TestCleanupRemovesAPullsStagingFolderOnceADayOld(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	if err := RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 5}); err != nil {
		t.Fatal(err)
	}
	stale, staleChunk := leftover(t, dir, cs, "host/a/.synctmp-111", "stale", 25*time.Hour)
	other, otherChunk := leftover(t, dir, cs, "host/.laptop/.synctmp-222", "other", 25*time.Hour)
	fresh, freshChunk := leftover(t, dir, cs, "host/a/.synctmp-333", "fresh", time.Hour)

	rep := cleanup(t, dir, nil)

	if !gone(stale) || !gone(other) {
		t.Fatal("a day-old staging folder of a pull was kept")
	}
	if cs.HasChunk(staleChunk) || cs.HasChunk(otherChunk) {
		t.Fatal("a dead pull's chunks were not freed in the same pass")
	}
	if gone(fresh) || !cs.HasChunk(freshChunk) {
		t.Fatal("a staging folder less than a day old was removed")
	}
	if rep.UnfinishedRemoved != 2 {
		t.Fatalf("report: unfinished %d", rep.UnfinishedRemoved)
	}
	mustClean(t, dir, false, "with a staging folder still too young to remove")
}

func TestCleanupForgetsAnInventoriedPullStagingFolder(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "staged")
	const key = "host/a/.synctmp-111"
	stage := filepath.Join(dir, filepath.FromSlash(key))
	if err := os.Rename(snap, stage); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	for _, path := range []string{stage, filepath.Join(stage, "index.json"), filepath.Join(stage, "data.didx")} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	collect(t, dir)
	if !listedSnapshots(dir)[key] {
		t.Fatal("GC did not record the staging folder with a manifest")
	}

	rep := cleanup(t, dir, nil)
	if !gone(stage) || listedSnapshots(dir)[key] {
		t.Fatal("cleanup did not remove the staging folder and its inventory entry")
	}
	if len(rep.Paused) != 0 || cs.HasChunk(chunk) {
		t.Fatalf("cleanup did not collect the staged chunk: paused = %v", rep.Paused)
	}
}
