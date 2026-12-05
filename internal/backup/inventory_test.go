package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// inventoryStore is a datastore whose registration remembers, as the server's
// does, whether it has a list of backups.
func inventoryStore(t *testing.T) (string, *ChunkStore) {
	t.Helper()
	resetChanges()
	t.Cleanup(resetChanges)
	started := map[string]bool{}
	oldStarted, oldMark := InventoryStarted, MarkInventoryStarted
	InventoryStarted = func(p string) bool { return started[p] }
	MarkInventoryStarted = func(p string) error { started[p] = true; return nil }
	t.Cleanup(func() { InventoryStarted, MarkInventoryStarted = oldStarted, oldMark })
	return setupGCStore(t)
}

// publish writes a finished backup with one index file naming one chunk, made
// long enough ago that a collection does not take it for one published while
// it ran. It returns the backup's folder and its chunk.
func publish(t *testing.T, dir string, cs *ChunkStore, key, content string) (snap, chunk string) {
	t.Helper()
	chunk = putTestChunk(t, cs, content)
	backdate(t, cs, chunk)
	parts := strings.Split(key, "/")
	createSnapshot(t, dir, parts[0], parts[1], parts[2],
		map[string][]byte{"data.didx": indexBytes(t, []string{chunk}, ".didx")}, 1)
	snap = filepath.Join(dir, filepath.FromSlash(key))
	old := time.Now().Add(-time.Hour)
	for _, name := range []string{"index.json", "data.didx"} {
		if err := os.Chtimes(filepath.Join(snap, name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	return snap, chunk
}

func collect(t *testing.T, dir string) *GCResult {
	t.Helper()
	res, err := RunGC(dir)
	if err != nil {
		t.Fatalf("RunGC: %v", err)
	}
	return res
}

func mustPause(t *testing.T, err error, want string) *CollectionPaused {
	t.Helper()
	var p *CollectionPaused
	if !errors.As(err, &p) {
		t.Fatalf("want cleanup paused, got %v", err)
	}
	if !strings.Contains(p.Error()+strings.Join(p.Texts(50), "\n"), want) {
		t.Fatalf("the pause does not say %q: %v", want, p.Texts(50))
	}
	return p
}

func chunkThere(cs *ChunkStore, digest string) bool {
	p, err := cs.chunkPath(digest)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// The case from the box: a backup's folder is gone and the server did not
// remove it. Its chunk must stay until the owner says the backup is gone.
func TestCollectionDeletesNothingWhenABackupVanished(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "kept")
	gone, chunk := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "of the vanished backup")
	collect(t, dir)

	if err := os.RemoveAll(gone); err != nil {
		t.Fatal(err)
	}
	_, err := RunGC(dir)
	p := mustPause(t, err, "host/b of 2026-05-01T10:00:00Z is no longer there")
	if !chunkThere(cs, chunk) {
		t.Fatal("the vanished backup's chunk was deleted")
	}
	st, _ := LoadState(dir)
	if st.GCPaused == nil || st.GCPaused.Key != p.Key() {
		t.Fatalf("the pause is not recorded for the datastore page: %+v", st.GCPaused)
	}

	// A second look is the same pause, not a new one.
	since := st.GCPaused.Since
	if _, err := RunGC(dir); err == nil {
		t.Fatal("the second collection ran")
	}
	if st, _ := LoadState(dir); !st.GCPaused.Since.Equal(since) {
		t.Fatal("an unchanged pause was given a new start time")
	}

	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatalf("AcceptVanished: %v", err)
	}
	if res := collect(t, dir); res.ChunksRemoved != 1 || chunkThere(cs, chunk) {
		t.Fatalf("after the owner accepted, the chunk was not collected: %+v", res)
	}
	if st, _ := LoadState(dir); st.GCPaused != nil {
		t.Fatal("the pause is still recorded")
	}
}

// A backup made after the last collection is on the list from the moment it
// is published, so it is protected before any collection has seen it.
func TestABackupPublishedSinceTheLastCollectionIsProtected(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "kept")
	collect(t, dir)

	snap, chunk := publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "new")
	NoteSnapshotPublished(dir, snap)
	if err := os.RemoveAll(snap); err != nil {
		t.Fatal(err)
	}
	_, err := RunGC(dir)
	mustPause(t, err, "host/a of 2026-05-02T10:00:00Z is no longer there")
	if !chunkThere(cs, chunk) {
		t.Fatal("the new backup's chunk was deleted")
	}
}

// What the server removes itself is not "vanished".
func TestPruneAndCollectDoNotPause(t *testing.T) {
	dir, cs := inventoryStore(t)
	_, old := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "old")
	publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "new")
	collect(t, dir)

	res, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	if err != nil || res.Removed != 1 {
		t.Fatalf("prune: %v %+v", err, res)
	}
	if gc := collect(t, dir); gc.ChunksRemoved != 1 || chunkThere(cs, old) {
		t.Fatalf("the pruned backup's chunk was not collected: %+v", gc)
	}
	if err := RemoveSnapshot(dir, filepath.Join(dir, "host", "a", "2026-05-02T10:00:00Z")); err != nil {
		t.Fatal(err)
	}
	collect(t, dir)
}

// A backup that is still listed but has lost an index file its manifest names:
// on an array, the file is on the absent disk.
func TestCollectionPausesWhenAListedBackupLostAnIndexFile(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)

	idx := filepath.Join(snap, "data.didx")
	saved, err := os.ReadFile(idx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(idx); err != nil {
		t.Fatal(err)
	}
	_, err = RunGC(dir)
	p := mustPause(t, err, "missing its index file data.didx")
	if !chunkThere(cs, chunk) {
		t.Fatal("the chunk was deleted")
	}

	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatalf("AcceptVanished: %v", err)
	}
	if res := collect(t, dir); res.ChunksRemoved != 1 {
		t.Fatalf("after the owner accepted, the chunk was not collected: %+v", res)
	}
	// Accepted once: the same missing file does not pause again.
	collect(t, dir)

	// The file comes back (the disk returned), then goes again: that is a new
	// loss, and the owner is asked again.
	if err := os.WriteFile(idx, saved, 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	os.Chtimes(idx, old, old)
	putTestChunk(t, cs, "data")
	collect(t, dir)
	if err := os.Remove(idx); err != nil {
		t.Fatal(err)
	}
	_, err = RunGC(dir)
	mustPause(t, err, "missing its index file data.didx")
}

func TestCollectionPausesOnADamagedManifest(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)

	manifest := filepath.Join(snap, "index.json")
	if err := os.WriteFile(manifest, []byte(`{"backup_type":"host","files":[`), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	os.Chtimes(manifest, old, old)
	_, err := RunGC(dir)
	p := mustPause(t, err, "its index.json is damaged")

	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatalf("AcceptVanished: %v", err)
	}
	// The index file still in the folder is still read, so its chunk stays.
	if res := collect(t, dir); res.ChunksRemoved != 0 || !chunkThere(cs, chunk) {
		t.Fatalf("a chunk still named by an index file was collected: %+v", res)
	}
}

// A backup whose index.json is on the absent disk leaves a folder that looks
// like an abandoned upload. Prune must not take it: the index files still in
// it are what keep its chunks.
func TestPruneLeavesAListedBackupThatLostItsManifest(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "newer")
	snap, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "manifest on the absent disk")
	collect(t, dir)

	if err := os.Remove(filepath.Join(snap, "index.json")); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(filepath.Join(snap, "data.didx"), old, old)
	os.Chtimes(snap, old, old)

	_, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 5}, false, nil)
	mustPause(t, err, "host/a of 2026-05-01T10:00:00Z is no longer there")
	// And the rule inside prune itself, for the cleanup pass that has made
	// the check already.
	res, err := pruneGroup(dir, "host", "a", RetentionPolicy{KeepLast: 5}, false, nil)
	if err != nil || len(res.RemovedAbandoned) != 0 {
		t.Fatalf("prune took the folder as an abandoned upload: %v %+v", err, res)
	}
	if _, err := os.Stat(filepath.Join(snap, "data.didx")); err != nil {
		t.Fatalf("the backup's index file was deleted: %v", err)
	}
}

// The list can itself be on the absent disk. The datastore's registration
// remembers that there was one.
func TestCollectionPausesWhenTheListItselfIsGone(t *testing.T) {
	dir, cs := inventoryStore(t)
	_, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	orphan := putTestChunk(t, cs, "of a backup on the absent disk")
	backdate(t, cs, orphan)
	// The first collection would sweep the orphan; keep it to stand for the
	// chunks of the backups that are out of sight.
	collect(t, dir)
	orphan = putTestChunk(t, cs, "of a backup on the absent disk")
	backdate(t, cs, orphan)

	if err := os.Remove(filepath.Join(dir, inventoryFile)); err != nil {
		t.Fatal(err)
	}
	_, err := RunGC(dir)
	p := mustPause(t, err, "list of this datastore's backups is missing")
	if !chunkThere(cs, orphan) || !chunkThere(cs, chunk) {
		t.Fatal("a chunk was deleted")
	}
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatalf("AcceptVanished: %v", err)
	}
	if res := collect(t, dir); res.ChunksRemoved != 1 {
		t.Fatalf("after the owner accepted: %+v", res)
	}
}

// A brand-new rotation disk at a path that has a list on record: its chunk
// store is made empty, so its own list starts there, complete, and nobody is
// asked anything.
func TestAFreshDiskAtAnInventoriedPathIsNotPaused(t *testing.T) {
	dir, cs := inventoryStore(t)
	if err := MarkInventoryStarted(dir); err != nil {
		t.Fatal(err)
	}
	collect(t, dir)
	snap, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "first")
	NoteSnapshotPublished(dir, snap)
	if !listedSnapshots(dir)["host/a/2026-05-01T10:00:00Z"] {
		t.Fatal("the first backup on a fresh disk was not listed")
	}
	collect(t, dir)
}

// The absent disk can hold the list and every backup folder, while chunks of
// those backups sit on the disk that is still here. That is not a fresh disk.
func TestAStoreWithChunksAndNoListIsNotTakenForNew(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)

	os.Remove(filepath.Join(dir, inventoryFile))
	os.RemoveAll(filepath.Join(dir, "host"))
	_, err := RunGC(dir)
	mustPause(t, err, "list of this datastore's backups is missing")
	if !chunkThere(cs, chunk) {
		t.Fatal("the chunk was deleted")
	}
	// A backup arriving now must not start a new list that forgets the rest.
	publish(t, dir, cs, "host/b/2026-05-02T10:00:00Z", "new")
	NoteSnapshotPublished(dir, filepath.Join(dir, "host", "b", "2026-05-02T10:00:00Z"))
	if _, err := os.Stat(filepath.Join(dir, inventoryFile)); err == nil {
		t.Fatal("a new upload started a list on a datastore whose list is missing")
	}
	if _, err := RunGC(dir); err == nil {
		t.Fatal("the collection ran")
	}
	_ = snap
}

// A new datastore has a list on record from the moment its chunk store is
// made, so losing the list before the first collection still pauses.
func TestANewDatastoreIsProtectedBeforeItsFirstCollection(t *testing.T) {
	dir, cs := inventoryStore(t)
	if !InventoryStarted(dir) {
		t.Fatal("a new datastore's list is not on record")
	}
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	NoteSnapshotPublished(dir, snap)
	os.Remove(filepath.Join(dir, inventoryFile))
	os.RemoveAll(filepath.Join(dir, "host"))
	_, err := RunGC(dir)
	mustPause(t, err, "list of this datastore's backups is missing")
	if !chunkThere(cs, chunk) {
		t.Fatal("the chunk was deleted")
	}
}

// With the chunk folder itself on the absent disk, a listed backup that is
// gone is still a pause, not "this datastore was never set up".
func TestAMissingChunkFolderDoesNotHideAPause(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)
	CloseAllChunkIndexes()
	os.RemoveAll(snap)
	if err := os.Rename(filepath.Join(dir, ".chunks"), filepath.Join(t.TempDir(), "chunks-away")); err != nil {
		t.Fatal(err)
	}
	_, err := RunGC(dir)
	mustPause(t, err, "is no longer there")
}

// The absent disk holds the chunk folder and the list; backup folders are
// still here. Setting the chunk store up again must not start a new list.
func TestSettingUpTheChunkStoreAgainDoesNotStartANewList(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)
	CloseAllChunkIndexes()
	os.Remove(filepath.Join(dir, inventoryFile))
	if err := os.Rename(filepath.Join(dir, ".chunks"), filepath.Join(t.TempDir(), "chunks-away")); err != nil {
		t.Fatal(err)
	}

	// An upload begins: the chunk store is set up again, and a backup lands.
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	snap, _ := publish(t, dir, cs, "host/b/2026-05-02T10:00:00Z", "new")
	NoteSnapshotPublished(dir, snap)
	if _, err := os.Stat(filepath.Join(dir, inventoryFile)); err == nil {
		t.Fatal("a new list was started over backups that are still here")
	}
	_, err := RunGC(dir)
	mustPause(t, err, "list of this datastore's backups is missing")
}

// A new datastore whose list cannot be put on record is not set up at all:
// the next try starts over.
func TestANewDatastoreIsNotSetUpWithoutItsListOnRecord(t *testing.T) {
	inventoryStore(t)
	MarkInventoryStarted = func(string) error { return errors.New("registration not writable") }
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if err := cs.Init(); err == nil {
		t.Fatal("the chunk store was set up though its list could not be recorded")
	}
	if cs.IsInitialized() {
		t.Fatal("the chunk folder was made")
	}
}

// The same when it comes back earlier, right after the index files were read:
// it is there for the check, but nothing of it was read.
func TestABackupThatReturnsRightAfterTheScanStopsTheCollection(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	back, chunk := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	collect(t, dir)
	away := filepath.Join(t.TempDir(), "absent-disk")
	os.Rename(back, away)
	_, err := RunGC(dir)
	p := mustPause(t, err, "host/b")
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatal(err)
	}
	afterIndexScan = func() {
		afterIndexScan = nil
		os.Rename(away, back)
		now := time.Now()
		os.Chtimes(filepath.Join(back, "index.json"), now, now)
	}
	t.Cleanup(func() { afterIndexScan = nil })
	_, err = RunGC(dir)
	mustPause(t, err, "came back while it was being read")
	if !chunkThere(cs, chunk) {
		t.Fatal("the returning backup's chunk was deleted")
	}
	collect(t, dir)
	if !chunkThere(cs, chunk) || !listedSnapshots(dir)["host/b/2026-05-01T10:00:00Z"] {
		t.Fatal("the returned backup was not kept and listed by the next collection")
	}
}

// The list and a backup are both away when the collection starts, and both
// come back after the index files were read. A list that could not be read
// before the scan says nothing about which backups are new.
func TestAListThatReturnsWithItsBackupDoesNotExcuseIt(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	back, chunk := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	collect(t, dir)
	awayDir := t.TempDir()
	list := filepath.Join(dir, inventoryFile)
	os.Rename(back, filepath.Join(awayDir, "snap"))
	os.Rename(list, filepath.Join(awayDir, "list"))
	afterIndexScan = func() {
		afterIndexScan = nil
		os.Rename(filepath.Join(awayDir, "snap"), back)
		os.Rename(filepath.Join(awayDir, "list"), list)
	}
	t.Cleanup(func() { afterIndexScan = nil })
	_, err := RunGC(dir)
	mustPause(t, err, "came back while it was being read")
	if !chunkThere(cs, chunk) {
		t.Fatal("the returning backup's chunk was deleted")
	}
	collect(t, dir)
}

// An accepted loss that is seen again is no longer accepted, even when the
// pass that saw it was paused for something else.
func TestAnAcceptedLossSeenAgainIsRetiredEvenWhilePaused(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	other, _ := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	collect(t, dir)
	idx := filepath.Join(snap, "data.didx")
	saved, _ := os.ReadFile(idx)
	os.Remove(idx)
	_, err := RunGC(dir)
	p := mustPause(t, err, "missing its index file data.didx")
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatal(err)
	}
	// The file is back, and a different backup is gone: the pass pauses.
	os.WriteFile(idx, saved, 0o644)
	away := filepath.Join(t.TempDir(), "absent-disk")
	os.Rename(other, away)
	if _, err := RunGC(dir); err == nil {
		t.Fatal("the collection ran with host/b away")
	}
	// Now the first file goes again while still paused. It is a new loss.
	os.Remove(idx)
	_, err = RunGC(dir)
	mustPause(t, err, "host/a of 2026-05-01T10:00:00Z is missing its index file data.didx")
}

// A server older than the list drops the record that a datastore has one.
// Back on this version, a list that is there puts the record back.
func TestAListThatIsThereRestoresItsRecord(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	collect(t, dir)
	started := false
	InventoryStarted = func(string) bool { return started }
	MarkInventoryStarted = func(string) error { started = true; return nil }
	NoteExistingInventory(dir)
	if !started {
		t.Fatal("the record was not restored from the list that is there")
	}
}

// On an upgraded datastore the first collection writes the list. An upload
// that finishes while that collection runs has no list to add itself to, so
// the collection lists it.
func TestAnUploadThatFinishesDuringTheFirstCollectionIsListed(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	os.Remove(filepath.Join(dir, inventoryFile))
	InventoryStarted = func(string) bool { return false }
	afterIndexScan = func() {
		afterIndexScan = nil
		snap, _ := publish(t, dir, cs, "host/b/2026-05-02T10:00:00Z", "b")
		NoteSnapshotPublished(dir, snap)
	}
	t.Cleanup(func() { afterIndexScan = nil })
	// The upload was under way when the collection began.
	uploading := fakeSessions{filepath.Join(dir, "host", "b", "2026-05-02T10:00:00Z")}
	if _, err := RunGCSafe(dir, uploading, nil); err != nil {
		t.Fatalf("RunGCSafe: %v", err)
	}
	if !listedSnapshots(dir)["host/b/2026-05-02T10:00:00Z"] {
		t.Fatal("the upload that finished during the first collection is not on the list")
	}
}

// An index file the owner accepted as lost comes back after the scan has
// passed it. It is here again and was not read: the run stops.
func TestAnAcceptedIndexFileThatReturnsAfterTheScanStopsTheCollection(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	collect(t, dir)
	idx := filepath.Join(snap, "data.didx")
	saved, _ := os.ReadFile(idx)
	os.Remove(idx)
	_, err := RunGC(dir)
	p := mustPause(t, err, "missing its index file data.didx")
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatal(err)
	}
	// Keep the chunk on disk to stand for the data the returning file names.
	afterIndexScan = func() {
		afterIndexScan = nil
		os.WriteFile(idx, saved, 0o644)
	}
	t.Cleanup(func() { afterIndexScan = nil })
	_, err = RunGC(dir)
	mustPause(t, err, "came back while it was being read")
	if !chunkThere(cs, chunk) {
		t.Fatal("the chunk of the returning index file was deleted")
	}
}

// A returned backup whose folder cannot be looked into is not "not there".
func TestABackupThatReturnsUnreadableStopsTheCollection(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	back, chunk := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	collect(t, dir)
	away := filepath.Join(t.TempDir(), "absent-disk")
	os.Rename(back, away)
	_, err := RunGC(dir)
	p := mustPause(t, err, "host/b")
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatal(err)
	}
	beforeRebuild = func() {
		os.Rename(away, back)
		os.Chmod(back, 0o000)
	}
	t.Cleanup(func() { beforeRebuild = nil; os.Chmod(back, 0o755) })
	if _, err := RunGC(dir); err == nil {
		t.Fatal("the collection ran past a returned backup it could not look into")
	}
	if !chunkThere(cs, chunk) {
		t.Fatal("the returning backup's chunk was deleted")
	}
}

// Nor is it set up when the list itself cannot be written, though the chunk
// folder could be made.
func TestANewDatastoreIsNotSetUpWithoutItsList(t *testing.T) {
	inventoryStore(t)
	dir := t.TempDir()
	// A folder where the list's temporary file goes: only the list fails.
	if err := os.Mkdir(filepath.Join(dir, inventoryFile+".tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	cs := NewChunkStore(dir)
	if err := cs.Init(); err == nil {
		t.Fatal("the chunk store was set up though its list could not be written")
	}
	if cs.IsInitialized() {
		t.Fatal("the chunk folder was made")
	}
}

// Nor over a list that is there and cannot be read: it is not replaced, and
// the chunk store is not set up beside it.
func TestANewChunkStoreIsNotSetUpBesideAnUnreadableList(t *testing.T) {
	inventoryStore(t)
	dir := t.TempDir()
	list := filepath.Join(dir, inventoryFile)
	os.WriteFile(list, []byte("{not json"), 0o600)
	cs := NewChunkStore(dir)
	if err := cs.Init(); err == nil {
		t.Fatal("the chunk store was set up beside a list that cannot be read")
	}
	if cs.IsInitialized() {
		t.Fatal("the chunk folder was made")
	}
	if data, _ := os.ReadFile(list); string(data) != "{not json" {
		t.Fatal("the unreadable list was replaced")
	}
}

// A disk that comes back while a collection runs brings backups whose index
// files the collection did not read. Nothing is swept; the next run reads them.
func TestABackupThatAppearsDuringACollectionStopsIt(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	back, chunk := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	collect(t, dir)
	// host/b is on a disk that is away; the owner accepted, then it returns
	// in the middle of the next collection.
	away := filepath.Join(t.TempDir(), "absent-disk")
	os.Rename(back, away)
	_, err := RunGC(dir)
	p := mustPause(t, err, "host/b")
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatal(err)
	}
	// It comes back with a new time on its manifest, as a folder copied back
	// by hand would: only the list tells it from a backup just published.
	beforeRebuild = func() {
		os.Rename(away, back)
		now := time.Now()
		os.Chtimes(filepath.Join(back, "index.json"), now, now)
	}
	t.Cleanup(func() { beforeRebuild = nil })
	_, err = RunGC(dir)
	mustPause(t, err, "came back while it was being read")
	if !chunkThere(cs, chunk) {
		t.Fatal("the returning backup's chunk was deleted")
	}
	beforeRebuild = nil
	collect(t, dir)
	if !chunkThere(cs, chunk) || !listedSnapshots(dir)["host/b/2026-05-01T10:00:00Z"] {
		t.Fatal("the returned backup was not kept and listed by the next collection")
	}
}

// A backup published while the scan ran is not held against the scan, but a
// recently touched manifest does not excuse an index file that is not there.
func TestARecentManifestDoesNotExcuseAMissingIndexFile(t *testing.T) {
	dir, cs := inventoryStore(t)
	old, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "old")
	publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "new")
	collect(t, dir)
	os.Remove(filepath.Join(old, "data.didx"))
	now := time.Now()
	os.Chtimes(filepath.Join(old, "index.json"), now, now)
	_, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	mustPause(t, err, "missing its index file data.didx")
	// A folder where the index file should be is not the index file.
	os.Mkdir(filepath.Join(old, "data.didx"), 0o755)
	_, err = RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	mustPause(t, err, "missing its index file data.didx")
}

// A pull stages index files in its own folder before the chunk store is set
// up. On a fresh rotation disk that must not be taken for an existing backup.
func TestAPullsStagingFolderDoesNotMakeAFreshDiskLookUsed(t *testing.T) {
	inventoryStore(t)
	dir := t.TempDir()
	stage := filepath.Join(dir, "host", "a", ".synctmp-1234")
	os.MkdirAll(stage, 0o755)
	os.WriteFile(filepath.Join(stage, "data.didx"), []byte("x"), 0o644)
	if err := NewChunkStore(dir).Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, inventoryFile)); err != nil {
		t.Fatalf("a fresh disk being pulled to did not get its list: %v", err)
	}
}

// The same when the list is readable but empty, because the backups' entries
// could not be written when they were published.
func TestPruneStopsWhenTheChunkFolderIsGoneAndTheListIsEmpty(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "old")
	publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "new")
	CloseAllChunkIndexes()
	if err := os.Rename(filepath.Join(dir, ".chunks"), filepath.Join(t.TempDir(), "chunks-away")); err != nil {
		t.Fatal(err)
	}
	_, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	mustPause(t, err, "chunk folder is missing")
	if !snapshotExists(dir, "host", "a", "2026-05-01T10:00:00Z") {
		t.Fatal("prune removed a backup with the chunk folder gone")
	}
}

// With the list readable and the chunk folder gone, prune removes nothing.
func TestPruneStopsWhenTheChunkFolderIsGone(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "old")
	publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "new")
	collect(t, dir)
	CloseAllChunkIndexes()
	if err := os.Rename(filepath.Join(dir, ".chunks"), filepath.Join(t.TempDir(), "chunks-away")); err != nil {
		t.Fatal(err)
	}
	_, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	mustPause(t, err, "chunk folder is missing")
	if !snapshotExists(dir, "host", "a", "2026-05-01T10:00:00Z") {
		t.Fatal("prune removed a backup with the chunk folder gone")
	}
}

// Prune must not remove anything before the whole check has been made: a
// listed backup missing an index file is exactly what an absent disk leaves.
func TestPruneChecksEverythingBeforeItRemoves(t *testing.T) {
	dir, cs := inventoryStore(t)
	old, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "old")
	publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "new")
	collect(t, dir)

	os.Remove(filepath.Join(old, "data.didx"))
	_, err := RunPruneSafe(dir, "host", "a", RetentionPolicy{KeepLast: 1}, false, nil)
	mustPause(t, err, "missing its index file data.didx")
	if !snapshotExists(dir, "host", "a", "2026-05-01T10:00:00Z") {
		t.Fatal("prune removed the backup before the check named it")
	}
	// The built-in pass makes the same check before its first prune.
	if err := RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 1}); err != nil {
		t.Fatal(err)
	}
	if rep := cleanup(t, dir, nil); len(rep.Paused) == 0 || rep.SnapshotsRemoved != 0 {
		t.Fatalf("the built-in pass pruned first: %+v", rep)
	}
}

// An accepted damaged manifest that is repaired is no longer accepted: if it
// is damaged again, the owner is asked again.
func TestAcceptingADamagedManifestEndsWhenItIsRepaired(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)
	manifest := filepath.Join(snap, "index.json")
	good, _ := os.ReadFile(manifest)
	old := time.Now().Add(-time.Hour)
	damage := func() {
		os.WriteFile(manifest, []byte(`{"files":[`), 0o644)
		os.Chtimes(manifest, old, old)
	}

	damage()
	_, err := RunGC(dir)
	p := mustPause(t, err, "its index.json is damaged")
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatal(err)
	}
	collect(t, dir)
	os.WriteFile(manifest, good, 0o644)
	os.Chtimes(manifest, old, old)
	collect(t, dir)
	damage()
	_, err = RunGC(dir)
	mustPause(t, err, "its index.json is damaged")
}

// Accepting one loss takes exactly that off the list. A backup published
// while the owner was deciding stays on it.
func TestAcceptTakesOnlyWhatWasShownOffTheList(t *testing.T) {
	dir, cs := inventoryStore(t)
	gone, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	collect(t, dir)
	os.RemoveAll(gone)
	_, err := RunGC(dir)
	p := mustPause(t, err, "host/a")

	// An upload finishes during the accept's own scan.
	afterIndexScan = func() {
		afterIndexScan = nil
		snap, _ := publish(t, dir, cs, "host/b/2026-05-02T10:00:00Z", "b")
		now := time.Now()
		os.Chtimes(filepath.Join(snap, "index.json"), now, now)
		NoteSnapshotPublished(dir, snap)
	}
	t.Cleanup(func() { afterIndexScan = nil })
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatalf("AcceptVanished: %v", err)
	}
	listed := listedSnapshots(dir)
	if listed["host/a/2026-05-01T10:00:00Z"] || !listed["host/b/2026-05-02T10:00:00Z"] {
		t.Fatalf("the list after the accept is wrong: %v", listed)
	}
}

// A manual collection that finds a backup gone ends "nothing changed" for the
// scheduler too: the next scheduled pass must look, and alert.
func TestAPauseEndsTheCleanMark(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	gone, _ := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	cleanup(t, dir, nil)
	mustClean(t, dir, true, "after a first pass")
	os.RemoveAll(gone)
	if _, err := RunGC(dir); err == nil {
		t.Fatal("the collection ran")
	}
	mustClean(t, dir, false, "after a manual collection paused")
}

// The first collection after the upgrade has no list. With every backup
// complete it runs as before and writes one.
func TestTheFirstCollectionWritesTheList(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	orphan := putTestChunk(t, cs, "orphan")
	backdate(t, cs, orphan)

	if res := collect(t, dir); res.ChunksRemoved != 1 {
		t.Fatalf("the first collection did not run as before: %+v", res)
	}
	if !listedSnapshots(dir)["host/a/2026-05-01T10:00:00Z"] {
		t.Fatal("the first collection did not list the backup")
	}
	if !InventoryStarted(dir) {
		t.Fatal("the datastore's registration does not say it has a list")
	}
}

// A folder that cannot be looked at may hold index files: the scan stops.
func TestAnUnreadableFolderStopsTheScan(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	dir, cs := inventoryStore(t)
	_, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	orphan := putTestChunk(t, cs, "orphan")
	backdate(t, cs, orphan)
	locked := filepath.Join(dir, "host", "a", "2026-05-01T10:00:00Z", "more")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })

	// It is a pause the owner sees, and one they cannot wave through.
	_, err := RunGC(dir)
	p := mustPause(t, err, "could not all be read")
	if err := AcceptVanished(dir, p.Key(), nil); !errors.Is(err, ErrCannotAccept) {
		t.Fatalf("want ErrCannotAccept, got %v", err)
	}
	if !chunkThere(cs, orphan) || !chunkThere(cs, chunk) {
		t.Fatal("a chunk was deleted")
	}
}

// The box case, 5 Dec 2026: the absent disk held the list itself and some of a
// listed backup's index files. The owner is shown both at once, and accepting
// what was shown is enough.
func TestOnePauseShowsEverythingAndOneAcceptAnswersIt(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	collect(t, dir)

	os.Remove(filepath.Join(dir, inventoryFile))
	os.Remove(filepath.Join(snap, "data.didx"))
	_, err := RunGC(dir)
	p := mustPause(t, err, "list of this datastore's backups is missing")
	mustPause(t, err, "host/a of 2026-05-01T10:00:00Z is missing its index file data.didx")
	// Prune's own check shows the same pause.
	_, perr := RunPruneSafe(dir, "host", "b", RetentionPolicy{KeepLast: 1}, false, nil)
	if pp := mustPause(t, perr, "missing its index file"); pp.Key() != p.Key() {
		t.Fatal("prune and collection describe the same state as two different pauses")
	}
	if err := AcceptVanished(dir, p.Key(), nil); err != nil {
		t.Fatalf("AcceptVanished: %v", err)
	}
	collect(t, dir)
}

// A whole backup that goes between the scan and the sweep is caught by the
// second look.
func TestABackupThatGoesAfterTheScanPauses(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)
	orphan := putTestChunk(t, cs, "orphan")
	backdate(t, cs, orphan)

	afterIndexScan = func() { os.RemoveAll(snap) }
	t.Cleanup(func() { afterIndexScan = nil })
	_, err := RunGC(dir)
	mustPause(t, err, "is no longer there")
	if !chunkThere(cs, orphan) || !chunkThere(cs, chunk) {
		t.Fatal("a chunk was deleted")
	}
}

// When the disk comes back the next collection carries on by itself.
func TestThePauseClearsWhenTheBackupIsBack(t *testing.T) {
	dir, cs := inventoryStore(t)
	snap, chunk := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "data")
	collect(t, dir)

	away := filepath.Join(t.TempDir(), "absent-disk")
	if err := os.Rename(snap, away); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGC(dir); err == nil {
		t.Fatal("the collection ran with the backup away")
	}
	if err := os.Rename(away, snap); err != nil {
		t.Fatal(err)
	}
	collect(t, dir)
	if st, _ := LoadState(dir); st.GCPaused != nil {
		t.Fatal("the pause is still recorded")
	}
	if !chunkThere(cs, chunk) {
		t.Fatal("the returned backup's chunk was deleted")
	}
}

// The owner accepts what they were shown, nothing more.
func TestAcceptRefusesAPauseThatChanged(t *testing.T) {
	dir, cs := inventoryStore(t)
	a, _ := publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "a")
	b, chunkB := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "b")
	collect(t, dir)

	os.RemoveAll(a)
	_, err := RunGC(dir)
	shown := mustPause(t, err, "host/a")
	// A second backup goes after the page was loaded.
	os.RemoveAll(b)
	if err := AcceptVanished(dir, shown.Key(), nil); !errors.Is(err, ErrPauseChanged) {
		t.Fatalf("want ErrPauseChanged, got %v", err)
	}
	if _, err := RunGC(dir); err == nil {
		t.Fatal("the collection ran")
	}
	if !chunkThere(cs, chunkB) {
		t.Fatal("the second backup's chunk was deleted")
	}
}

// The built-in pass prunes nothing and collects nothing while paused, says so
// in its report without calling it an error, is not taken for a clean pass,
// and is alerted once.
func TestAPausedCleanupPassDeletesNothingAndAlertsOnce(t *testing.T) {
	dir, cs := inventoryStore(t)
	publish(t, dir, cs, "host/a/2026-05-01T10:00:00Z", "old")
	publish(t, dir, cs, "host/a/2026-05-02T10:00:00Z", "new")
	gone, chunk := publish(t, dir, cs, "host/b/2026-05-01T10:00:00Z", "vanishes")
	if err := RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 5}); err != nil {
		t.Fatal(err)
	}
	cleanup(t, dir, nil)
	mustClean(t, dir, true, "after a first pass")

	os.RemoveAll(gone)
	if err := RememberRetention(dir, "host", "a", RetentionPolicy{KeepLast: 1}); err != nil {
		t.Fatal(err)
	}
	rep := cleanup(t, dir, nil)
	if len(rep.Paused) == 0 || len(rep.Errors) != 0 {
		t.Fatalf("want a paused pass with no errors: %+v", rep)
	}
	if rep.SnapshotsRemoved != 0 || rep.GC != nil {
		t.Fatalf("a paused pass pruned or collected: %+v", rep)
	}
	if !snapshotExists(dir, "host", "a", "2026-05-01T10:00:00Z") || !chunkThere(cs, chunk) {
		t.Fatal("a paused pass deleted something")
	}
	mustClean(t, dir, false, "after a paused pass")

	pause, ok := PauseToAlert(dir)
	if !ok {
		t.Fatal("no alert for a new pause")
	}
	// An alert that could not be sent is tried again.
	if _, ok := PauseToAlert(dir); !ok {
		t.Fatal("an undelivered alert was not offered again")
	}
	PauseAlerted(dir, pause.Key)
	cleanup(t, dir, nil)
	if _, ok := PauseToAlert(dir); ok {
		t.Fatal("the same pause was alerted twice")
	}
}
