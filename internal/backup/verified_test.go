package backup

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

const thirtyDays = 30 * 24 * time.Hour

var dueIn30 = VerifyOptions{ReverifyAfter: thirtyDays}

// verifiedEnv is a datastore with a few backups and a record of every chunk
// verify reads.
type verifiedEnv struct {
	t     *testing.T
	dir   string
	cs    *ChunkStore
	reads []string
	clock time.Time
}

func newVerifiedEnv(t *testing.T) *verifiedEnv {
	t.Helper()
	dir, cs := setupVerifyStore(t)
	e := &verifiedEnv{t: t, dir: dir, cs: cs, clock: time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)}
	resetVerified()
	chunkChecked = func(d string) { e.reads = append(e.reads, d) }
	verifyNow = func() time.Time { return e.clock }
	t.Cleanup(func() {
		chunkChecked = nil
		beforeSnapshotVerify = nil
		verifyNow = time.Now
		resetVerified()
	})
	return e
}

// backup adds a backup holding one chunk per payload and returns its folder
// and the chunk digests.
func (e *verifiedEnv) backup(id, ts string, payloads ...string) (string, []string) {
	e.t.Helper()
	var digests []string
	for _, p := range payloads {
		d := hexDigest([]byte(p))
		if _, err := e.cs.PutChunk(d, []byte(p)); err != nil {
			e.t.Fatal(err)
		}
		digests = append(digests, d)
	}
	createSnapshot(e.t, e.dir, "vm", id, ts, map[string][]byte{"disk0.fidx": indexBytes(e.t, digests, ".fidx")}, int64(len(digests)))
	return filepath.Join(e.dir, "vm", id, ts), digests
}

func (e *verifiedEnv) run(opts VerifyOptions) *VerifyResult {
	e.t.Helper()
	e.reads = nil
	res, err := RunVerifyWithSessions(e.dir, nil, nil, opts, nil)
	if err != nil {
		e.t.Fatalf("verify: %v", err)
	}
	return res
}

// runKeepingHook is run for a test that has set chunkChecked itself.
func (e *verifiedEnv) runKeepingHook(opts VerifyOptions) *VerifyResult {
	e.t.Helper()
	res, err := RunVerifyWithSessions(e.dir, nil, nil, opts, nil)
	if err != nil {
		e.t.Fatalf("verify: %v", err)
	}
	return res
}

func (e *verifiedEnv) records() map[string]verifiedRecord {
	e.t.Helper()
	var fd verifiedFileData
	if err := readJSON(filepath.Join(e.dir, verifiedFile), &fd); err != nil {
		e.t.Fatal(err)
	}
	return fd.Records
}

// pullReplaces rewrites a backup's index.json with different content, as a
// pull that replaces an old copy in place does.
func (e *verifiedEnv) pullReplaces(snap string) {
	e.t.Helper()
	m, err := chunkfmt.ReadManifest(snap)
	if err != nil {
		e.t.Fatal(err)
	}
	m.CreatedAt = m.CreatedAt.Add(time.Hour)
	if err := os.Remove(filepath.Join(snap, "index.json")); err != nil {
		e.t.Fatal(err)
	}
	if err := chunkfmt.WriteManifest(snap, m); err != nil {
		e.t.Fatal(err)
	}
}

// moveAway renames the datastore folder, so anything that opens a file on it
// fails; the folder comes back when the test ends.
func (e *verifiedEnv) moveAway() {
	e.t.Helper()
	away := e.dir + ".away"
	if err := os.Rename(e.dir, away); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { os.Rename(away, e.dir) })
}

func (e *verifiedEnv) corrupt(digest string) {
	e.t.Helper()
	p, err := e.cs.chunkPath(digest)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("not the chunk any more"), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// AC1: a backup that passed is not read again within the re-verify age.
func TestVerifiedBackupIsNotReadAgainWithinTheAge(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one", "two")
	e.backup("101", "2026-05-02T12:00:00Z", "three")

	first := e.run(dueIn30)
	if first.SnapshotsChecked != 2 || len(e.reads) == 0 || len(first.Errors) != 0 {
		t.Fatalf("first run: checked=%d reads=%d errors=%v", first.SnapshotsChecked, len(e.reads), first.Errors)
	}
	MarkChanged(e.dir) // so the second run cannot be skipped whole: it must look at each backup
	second := e.run(dueIn30)
	if len(e.reads) != 0 {
		t.Fatalf("the second run read %d chunk(s) of backups that had passed", len(e.reads))
	}
	if second.SnapshotsChecked != 0 || second.SnapshotsAlreadyVerified != 2 {
		t.Fatalf("checked=%d already=%d, want 0 and 2", second.SnapshotsChecked, second.SnapshotsAlreadyVerified)
	}
}

// AC7: nothing changed since a clean run, so no file on the datastore is opened.
// The folder is moved away: a run that opened anything would fail.
func TestSecondVerifyWithNothingChangedOpensNoFile(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)

	e.moveAway()
	e.reads = nil
	res, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil)
	if err != nil {
		t.Fatalf("a run with nothing to do touched the datastore: %v", err)
	}
	if res.SnapshotsAlreadyVerified != 2 || res.SnapshotsChecked != 0 || len(res.Errors) != 0 || len(e.reads) != 0 {
		t.Fatalf("result %+v reads %d", res, len(e.reads))
	}
}

// AC2: a backup that finished while a verify was running is verified by the next.
func TestBackupFinishedDuringARunIsVerifiedByTheNextRun(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	added := false
	beforeSnapshotVerify = func(string) {
		if added {
			return
		}
		added = true
		e.backup("101", "2026-05-02T12:00:00Z", "arrived-meanwhile")
		MarkChanged(e.dir) // a finished backup moves the counter
	}
	e.run(dueIn30)
	beforeSnapshotVerify = nil

	// No MarkChanged here: the counter already moved during the first run.
	second := e.run(dueIn30)
	if second.SnapshotsChecked != 1 || second.SnapshotsAlreadyVerified != 1 {
		t.Fatalf("checked=%d already=%d, want the new backup checked and the old one not", second.SnapshotsChecked, second.SnapshotsAlreadyVerified)
	}
	if _, ok := verifiedFor(e.dir).get("vm/101/2026-05-02T12:00:00Z"); !ok {
		t.Fatal("the new backup was not recorded")
	}
}

// AC9: after a restart the first run lists the backups, reads each index.json
// and verifies only what is new.
func TestAfterARestartOnlyNewBackupsAreVerified(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)

	_, fresh := e.backup("102", "2026-05-03T12:00:00Z", "brand-new")
	resetVerified() // the restart
	res := e.run(dueIn30)
	if res.SnapshotsChecked != 1 || res.SnapshotsAlreadyVerified != 2 {
		t.Fatalf("checked=%d already=%d, want 1 and 2", res.SnapshotsChecked, res.SnapshotsAlreadyVerified)
	}
	if len(e.reads) != 1 || e.reads[0] != fresh[0] {
		t.Fatalf("read %v, want only the new backup's chunk", e.reads)
	}
}

// After a restart nothing is known, so a run is never skipped whole even when
// every record on disk is current.
func TestAfterARestartTheRunIsNotSkippedWhole(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	resetVerified()
	e.moveAway()
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err == nil {
		t.Fatal("the first run after a restart returned without looking at the datastore")
	}
}

// AC4: an index.json that changed since the backup was verified (a pull
// replaced it) is verified again.
func TestBackupWhoseIndexChangedIsVerifiedAgain(t *testing.T) {
	e := newVerifiedEnv(t)
	snap, digests := e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)

	e.pullReplaces(snap)
	MarkChanged(e.dir)
	res := e.run(dueIn30)
	if res.SnapshotsChecked != 1 || res.SnapshotsAlreadyVerified != 1 {
		t.Fatalf("checked=%d already=%d, want 1 and 1", res.SnapshotsChecked, res.SnapshotsAlreadyVerified)
	}
	if len(e.reads) != 1 || e.reads[0] != digests[0] {
		t.Fatalf("read %v, want the replaced backup's chunk", e.reads)
	}
}

// AC5: a backup that failed is checked again by the next run, even though the
// change counter has not moved.
func TestFailedBackupIsCheckedAgainWithTheCounterUnchanged(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "good")
	bad, _ := e.backup("101", "2026-05-02T12:00:00Z", "bad")
	if err := os.WriteFile(filepath.Join(bad, "disk0.fidx"), []byte("garbled"), 0o644); err != nil {
		t.Fatal(err)
	}

	first := e.run(dueIn30)
	if len(first.Errors) == 0 || first.SnapshotsAlreadyVerified != 0 {
		t.Fatalf("setup: errors=%v already=%d", first.Errors, first.SnapshotsAlreadyVerified)
	}
	second := e.run(dueIn30) // no MarkChanged
	if len(second.Errors) == 0 || second.SnapshotsChecked != 1 || second.SnapshotsAlreadyVerified != 1 {
		t.Fatalf("errors=%v checked=%d already=%d: the failed backup was not looked at again",
			second.Errors, second.SnapshotsChecked, second.SnapshotsAlreadyVerified)
	}
}

// AC5: so is a backup that was skipped because it was still uploading.
func TestBackupSkippedAsUploadingIsCheckedAgainWithTheCounterUnchanged(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "good")
	uploading := filepath.Join(e.dir, "vm", "101", "2026-05-02T12:00:00Z")
	if err := os.MkdirAll(uploading, 0o755); err != nil {
		t.Fatal(err)
	}
	live := fakeSessions{uploading}
	run := func() *VerifyResult {
		res, err := RunVerifyWithSessions(e.dir, nil, live, dueIn30, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if first := run(); first.SnapshotsSkipped != 1 {
		t.Fatalf("setup: skipped=%d", first.SnapshotsSkipped)
	}
	if second := run(); second.SnapshotsSkipped != 1 || second.SnapshotsAlreadyVerified != 1 {
		t.Fatalf("skipped=%d already=%d: the run was skipped whole and never looked at the upload again",
			second.SnapshotsSkipped, second.SnapshotsAlreadyVerified)
	}
}

// AC6: a corrupt chunk shared with a backup that was not read this time drops
// every record, and the next run reads every backup.
func TestCorruptSharedChunkDropsEveryRecord(t *testing.T) {
	e := newVerifiedEnv(t)
	snapA, digestsA := e.backup("100", "2026-05-01T12:00:00Z", "shared", "only-a")
	e.backup("101", "2026-05-02T12:00:00Z", "shared", "only-b")
	e.backup("102", "2026-05-03T12:00:00Z", "unrelated")
	e.run(dueIn30)
	if len(e.records()) != 3 {
		t.Fatalf("setup: %d records", len(e.records()))
	}

	e.corrupt(digestsA[0])
	e.pullReplaces(snapA) // only backup 100 is due to be read again
	MarkChanged(e.dir)
	second := e.run(dueIn30)
	if second.ChunksCorrupt == 0 || second.SnapshotsAlreadyVerified != 2 {
		t.Fatalf("corrupt=%d already=%d: setup did not find the damage through backup 100", second.ChunksCorrupt, second.SnapshotsAlreadyVerified)
	}
	if n := len(e.records()); n != 0 {
		t.Fatalf("%d record(s) kept after damage to a shared chunk", n)
	}

	third := e.run(dueIn30) // counter unchanged
	if third.SnapshotsChecked != 3 || third.SnapshotsAlreadyVerified != 0 {
		t.Fatalf("checked=%d already=%d, want all three read", third.SnapshotsChecked, third.SnapshotsAlreadyVerified)
	}
	if !contains(e.reads, hexDigest([]byte("unrelated"))) {
		t.Fatal("the unrelated backup was not read")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// An unrepairable chunk also leaves nothing recorded and nothing skippable.
func TestUnrepairableChunkDropsEveryRecord(t *testing.T) {
	e := newVerifiedEnv(t)
	_, digests := e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)
	p, err := e.cs.chunkPath(digests[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(thirtyDays + time.Hour) // both are due
	res, err := RunVerifyWithSessions(e.dir, &fakeRepair{fail: true}, nil, dueIn30, nil)
	if err != nil || res.ChunksUnrepairable == 0 {
		t.Fatalf("setup: %+v %v", res, err)
	}
	if n := len(e.records()); n != 0 {
		t.Fatalf("%d record(s) kept after an unrepairable chunk", n)
	}
}

// A record older than the re-verify age is read again; one inside it is not.
func TestRecordOlderThanTheAgeIsVerifiedAgain(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)

	e.clock = e.clock.Add(29 * 24 * time.Hour)
	MarkChanged(e.dir)
	if res := e.run(dueIn30); res.SnapshotsAlreadyVerified != 1 || len(e.reads) != 0 {
		t.Fatalf("at 29 days: already=%d reads=%d", res.SnapshotsAlreadyVerified, len(e.reads))
	}
	e.clock = e.clock.Add(2 * 24 * time.Hour)
	if res := e.run(dueIn30); res.SnapshotsChecked != 1 || len(e.reads) == 0 {
		t.Fatalf("at 31 days: checked=%d reads=%d", res.SnapshotsChecked, len(e.reads))
	}
}

// A due record keeps a whole-run skip from happening even with nothing changed.
func TestDueRecordPreventsTheWholeRunSkip(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	e.clock = e.clock.Add(thirtyDays + time.Hour)
	e.moveAway()
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err == nil {
		t.Fatal("a run with a due record returned without looking at the datastore")
	}
}

// A clean run older than seven days no longer stands in for the next one.
func TestCompleteRunOlderThanSevenDaysIsNotSkippedWhole(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)

	e.moveAway()
	e.clock = e.clock.Add(6 * 24 * time.Hour)
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err != nil {
		t.Fatalf("a clean run from 6 days ago was not trusted: %v", err)
	}
	e.clock = e.clock.Add(2 * 24 * time.Hour)
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err == nil {
		t.Fatal("a clean run from 8 days ago was still trusted")
	}
}

// Full reads everything, as a verify by hand does, and still leaves records.
func TestFullReadsEverythingAndRecords(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)

	MarkChanged(e.dir)
	full := e.run(VerifyOptions{Full: true, ReverifyAfter: thirtyDays})
	if full.SnapshotsChecked != 2 || full.SnapshotsAlreadyVerified != 0 || len(e.reads) != 2 {
		t.Fatalf("checked=%d already=%d reads=%d", full.SnapshotsChecked, full.SnapshotsAlreadyVerified, len(e.reads))
	}

	resetVerified()
	e.dir2Records(2)
	if res := e.run(dueIn30); res.SnapshotsAlreadyVerified != 2 {
		t.Fatalf("the full run left no usable records: already=%d", res.SnapshotsAlreadyVerified)
	}
	// The wrappers a manual verify uses mean Full.
	if res, err := RunVerify(e.dir); err != nil || res.SnapshotsAlreadyVerified != 0 || res.SnapshotsChecked != 2 {
		t.Fatalf("RunVerify skipped work: %+v %v", res, err)
	}
}

func (e *verifiedEnv) dir2Records(want int) {
	e.t.Helper()
	if n := len(e.records()); n != want {
		e.t.Fatalf("%d records on disk, want %d", n, want)
	}
}

// A re-verify age of zero never skips anything.
func TestZeroAgeNeverSkips(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(VerifyOptions{})
	res := e.run(VerifyOptions{})
	if res.SnapshotsChecked != 1 || res.SnapshotsAlreadyVerified != 0 || len(e.reads) == 0 {
		t.Fatalf("checked=%d already=%d reads=%d", res.SnapshotsChecked, res.SnapshotsAlreadyVerified, len(e.reads))
	}
}

// AC10: a record dated in the future, with a malformed hash, or made under
// another key or strictness, is ignored.
func TestRecordsThatCannotBeTrustedAreIgnored(t *testing.T) {
	setup := func() (*verifiedEnv, map[string]string) {
		e := newVerifiedEnv(t)
		keys := map[string]string{}
		for i, ts := range []string{"2026-05-01T12:00:00Z", "2026-05-02T12:00:00Z", "2026-05-03T12:00:00Z"} {
			id := fmt.Sprint(100 + i)
			e.backup(id, ts, "payload-"+id)
			keys[id] = "vm/" + id + "/" + ts
		}
		e.run(dueIn30)
		resetVerified()
		return e, keys
	}
	edit := func(e *verifiedEnv, fn func(*verifiedFileData)) {
		e.t.Helper()
		path := filepath.Join(e.dir, verifiedFile)
		var fd verifiedFileData
		b, err := os.ReadFile(path)
		if err != nil {
			e.t.Fatal(err)
		}
		if err := json.Unmarshal(b, &fd); err != nil {
			e.t.Fatal(err)
		}
		fn(&fd)
		out, _ := json.Marshal(fd)
		if err := os.WriteFile(path, out, 0o600); err != nil {
			e.t.Fatal(err)
		}
	}

	t.Run("future time and malformed hash", func(t *testing.T) {
		e, keys := setup()
		edit(e, func(fd *verifiedFileData) {
			r := fd.Records[keys["100"]]
			r.VerifiedAt = e.clock.Add(time.Hour)
			fd.Records[keys["100"]] = r
			r = fd.Records[keys["101"]]
			r.ManifestSHA256 = "not-a-hash"
			fd.Records[keys["101"]] = r
		})
		res := e.run(dueIn30)
		if res.SnapshotsChecked != 2 || res.SnapshotsAlreadyVerified != 1 {
			t.Fatalf("checked=%d already=%d, want the two bad records read again", res.SnapshotsChecked, res.SnapshotsAlreadyVerified)
		}
	})
	t.Run("another key", func(t *testing.T) {
		e, _ := setup()
		edit(e, func(fd *verifiedFileData) { fd.KeyID = "made-under-another-key" })
		if res := e.run(dueIn30); res.SnapshotsChecked != 3 || res.SnapshotsAlreadyVerified != 0 {
			t.Fatalf("checked=%d already=%d, want everything read", res.SnapshotsChecked, res.SnapshotsAlreadyVerified)
		}
	})
	t.Run("another strictness", func(t *testing.T) {
		e, _ := setup()
		edit(e, func(fd *verifiedFileData) { fd.Strict = true })
		if res := e.run(dueIn30); res.SnapshotsChecked != 3 || res.SnapshotsAlreadyVerified != 0 {
			t.Fatalf("checked=%d already=%d, want everything read", res.SnapshotsChecked, res.SnapshotsAlreadyVerified)
		}
	})
	t.Run("a record of the wrong shape", func(t *testing.T) {
		e, keys := setup()
		edit(e, func(fd *verifiedFileData) {
			fd.Records["../../outside"] = fd.Records[keys["100"]]
		})
		if res := e.run(dueIn30); res.SnapshotsAlreadyVerified != 3 {
			t.Fatalf("already=%d: the good records were lost", res.SnapshotsAlreadyVerified)
		}
		if _, bad := e.records()["../../outside"]; bad {
			t.Fatal("a record that names no backup was kept")
		}
	})
}

// The records are a hint: an unreadable file is the same as none.
func TestUnreadableRecordFileMeansVerifyingEverything(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	resetVerified()
	if err := os.WriteFile(filepath.Join(e.dir, verifiedFile), []byte("{ torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := e.run(dueIn30); res.SnapshotsChecked != 1 || len(res.Errors) != 0 {
		t.Fatalf("checked=%d errors=%v", res.SnapshotsChecked, res.Errors)
	}
}

// AC11: an already-verified backup whose index file is missing or the wrong
// size is reported, and its record is removed.
func TestAlreadyVerifiedBackupWithAMissingOrShortIndexFileIsReported(t *testing.T) {
	for name, damage := range map[string]func(path string) error{
		"missing":    os.Remove,
		"wrong size": func(p string) error { return os.WriteFile(p, []byte("short"), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newVerifiedEnv(t)
			snap, _ := e.backup("100", "2026-05-01T12:00:00Z", "one")
			e.backup("101", "2026-05-02T12:00:00Z", "two")
			e.run(dueIn30)

			if err := damage(filepath.Join(snap, "disk0.fidx")); err != nil {
				t.Fatal(err)
			}
			MarkChanged(e.dir)
			res := e.run(dueIn30)
			if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "disk0.fidx") || res.SnapshotsChecked != 1 || res.SnapshotsAlreadyVerified != 1 {
				t.Fatalf("errors=%v checked=%d already=%d", res.Errors, res.SnapshotsChecked, res.SnapshotsAlreadyVerified)
			}
			if _, ok := e.records()["vm/100/2026-05-01T12:00:00Z"]; ok {
				t.Fatal("the record of the damaged backup was kept")
			}
			if len(e.reads) != 0 {
				t.Fatalf("the look at the index file read %d chunk(s)", len(e.reads))
			}
		})
	}
}

// A folder that could not be listed says nothing about whether its backups are
// still there: their records stay. A backup that is confirmed gone loses its.
func TestFolderListingErrorDoesNotDropRecords(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists any folder")
	}
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)

	group := filepath.Join(e.dir, "vm", "100")
	if err := os.Chmod(group, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(group, 0o755) })
	MarkChanged(e.dir)
	res := e.run(dueIn30)
	if res.SnapshotsAlreadyVerified != 1 {
		t.Fatalf("setup: already=%d", res.SnapshotsAlreadyVerified)
	}
	if n := len(e.records()); n != 2 {
		t.Fatalf("%d record(s) after a folder could not be listed, want both kept", n)
	}

	os.Chmod(group, 0o755)
	MarkChanged(e.dir)
	if res := e.run(dueIn30); res.SnapshotsAlreadyVerified != 2 {
		t.Fatalf("after the folder came back: already=%d, want 2", res.SnapshotsAlreadyVerified)
	}
}

// The run that could not list a folder is not complete, so it never stands in
// for the next one.
func TestRunThatCouldNotListAFolderIsNotSkippedWhole(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists any folder")
	}
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	group := filepath.Join(e.dir, "vm", "100")
	os.Chmod(group, 0o000)
	t.Cleanup(func() { os.Chmod(group, 0o755) })
	MarkChanged(e.dir)
	e.run(dueIn30)
	os.Chmod(group, 0o755)
	e.moveAway()
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err == nil {
		t.Fatal("an incomplete run was trusted as a whole")
	}
}

func TestRecordOfABackupThatIsGoneIsDropped(t *testing.T) {
	e := newVerifiedEnv(t)
	snap, _ := e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)
	if err := os.RemoveAll(snap); err != nil {
		t.Fatal(err)
	}
	MarkChanged(e.dir)
	e.run(dueIn30)
	recs := e.records()
	if _, ok := recs["vm/100/2026-05-01T12:00:00Z"]; ok || len(recs) != 1 {
		t.Fatalf("records after a prune: %v", recs)
	}
}

// An unplugged disk may be damaged or swapped, so nothing said about it is kept.
func TestDroppedVerifiedStateForgetsTheLastRun(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	DropVerified(e.dir)
	e.moveAway()
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err == nil {
		t.Fatal("a run after the state was dropped was skipped whole")
	}
}

// Writing the records is not a change to the datastore, or no run could ever
// be skipped.
func TestSavingRecordsDoesNotMoveTheChangeCounter(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	before := ChangeGeneration(e.dir)
	e.run(dueIn30)
	if after := ChangeGeneration(e.dir); after != before {
		t.Fatalf("counter moved from %d to %d during a verify", before, after)
	}
}

// A datastore with a key signs its manifests with a subkey of it: records are
// made under that key and are dropped when it changes.
func TestRecordsAreMadeUnderTheManifestKey(t *testing.T) {
	var k1, k2 [32]byte
	k2[0] = 1
	if manifestKeyID(k1, false) != "none" {
		t.Fatal("a datastore without a key must read none")
	}
	a, b := manifestKeyID(k1, true), manifestKeyID(k2, true)
	if a == b || len(a) != 16 || a == "none" {
		t.Fatalf("key ids %q and %q", a, b)
	}
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	e.clock = e.clock.Add(time.Minute)
	vs := verifiedFor(e.dir)
	vs.open(e.dir, a, false, e.clock, false)
	if _, ok := vs.get("vm/100/2026-05-01T12:00:00Z"); ok {
		t.Fatal("a record made without a key survived a key being set")
	}
}

// A chunk that had to be repaired was damaged on disk all the same. The
// backups that were skipped in that run are not taken on trust afterwards.
func TestARepairedChunkDropsEveryRecordToo(t *testing.T) {
	e := newVerifiedEnv(t)
	snapA, digestsA := e.backup("100", "2026-05-01T12:00:00Z", "shared", "only-a")
	e.backup("101", "2026-05-02T12:00:00Z", "shared", "only-b")
	e.run(dueIn30)
	if len(e.records()) != 2 {
		t.Fatalf("setup: %d records", len(e.records()))
	}

	e.corrupt(digestsA[0])
	e.pullReplaces(snapA)
	MarkChanged(e.dir)
	repair := &fakeRepair{chunks: map[string][]byte{digestsA[0]: []byte("shared")}}
	e.reads = nil
	second, err := RunVerifyWithSessions(e.dir, repair, nil, dueIn30, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.ChunksRepaired != 1 || second.ChunksCorrupt != 0 {
		t.Fatalf("repaired=%d corrupt=%d: setup did not repair the chunk", second.ChunksRepaired, second.ChunksCorrupt)
	}
	if n := len(e.records()); n != 0 {
		t.Fatalf("%d record(s) kept after a chunk was found damaged and repaired", n)
	}
	third := e.run(dueIn30)
	if third.SnapshotsChecked != 2 || third.SnapshotsAlreadyVerified != 0 {
		t.Fatalf("checked=%d already=%d, want both read", third.SnapshotsChecked, third.SnapshotsAlreadyVerified)
	}
}

// A full read that is owed (a removable disk came back) is done by the next
// run whatever it was asked for, and stays owed until one completes.
func TestAnOwedFullVerifyReadsEverythingOnce(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.backup("101", "2026-05-02T12:00:00Z", "two")
	e.run(dueIn30)

	RequireFullVerify(e.dir)
	owed := e.run(dueIn30)
	if owed.SnapshotsChecked != 2 || owed.SnapshotsAlreadyVerified != 0 {
		t.Fatalf("checked=%d already=%d, want everything read after the disk came back", owed.SnapshotsChecked, owed.SnapshotsAlreadyVerified)
	}
	after := e.run(dueIn30)
	if after.SnapshotsChecked != 0 {
		t.Fatalf("checked=%d: the full read was repeated", after.SnapshotsChecked)
	}
}

// Backups A and B share a chunk whose bytes on disk are wrong. A is pruned
// while it is being read. What A found is still true of B.
func TestDamageFoundInABackupRemovedMidRunStillDropsEveryRecord(t *testing.T) {
	e := newVerifiedEnv(t)
	snapA, digestsA := e.backup("100", "2026-05-01T12:00:00Z", "shared", "only-a")
	e.backup("101", "2026-05-02T12:00:00Z", "shared", "only-b")
	e.run(dueIn30)
	if len(e.records()) != 2 {
		t.Fatalf("setup: %d records", len(e.records()))
	}

	e.corrupt(digestsA[0])
	e.pullReplaces(snapA) // only A is due to be read again
	MarkChanged(e.dir)
	last := digestsA[len(digestsA)-1]
	chunkChecked = func(d string) {
		if d == last { // A's last chunk: the shared one has been read by now
			if err := os.Rename(snapA, snapA+".pruned"); err != nil {
				t.Fatal(err)
			}
		}
	}
	res := e.runKeepingHook(dueIn30)
	if res.SnapshotsSkipped != 1 || res.ChunksCorrupt != 0 {
		t.Fatalf("skipped=%d corrupt=%d: setup did not remove A while it was read", res.SnapshotsSkipped, res.ChunksCorrupt)
	}
	if n := len(e.records()); n != 0 {
		t.Fatalf("%d record(s) kept though a shared chunk was found damaged", n)
	}
}

// The disk comes back while a full read is already running. That run read
// some of it before the return, so the full read the return asked for is
// still owed afterwards.
func TestAFullVerifyDoesNotAnswerARequestMadeWhileItRan(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)

	asked := false
	chunkChecked = func(string) {
		if !asked {
			asked = true
			RequireFullVerify(e.dir)
		}
	}
	e.runKeepingHook(VerifyOptions{Full: true})
	if !asked {
		t.Fatal("setup: the full run read no chunk")
	}
	chunkChecked = func(d string) { e.reads = append(e.reads, d) }
	after := e.run(dueIn30)
	if after.SnapshotsChecked != 1 || after.SnapshotsAlreadyVerified != 0 {
		t.Fatalf("checked=%d already=%d: the full read asked for mid-run was dropped", after.SnapshotsChecked, after.SnapshotsAlreadyVerified)
	}
	if e.run(dueIn30).SnapshotsChecked != 0 {
		t.Fatal("the full read was repeated after it had been done")
	}
}

// The lock around what is remembered is shared by every datastore. It is not
// held while a datastore's own file is read, so one whose disk has stalled
// does not stop a returning disk on another from being noted.
func TestTheRecordFileIsReadWithoutHoldingTheSharedLock(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	resetVerified() // as after a restart: the next run loads the file

	// A fifo in place of the file: opening it blocks, as a stalled disk would.
	file := filepath.Join(e.dir, verifiedFile)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Skip("no fifo here: ", err)
	}
	reading := make(chan struct{})
	beforeRecordRead = func() { close(reading) }
	defer func() { beforeRecordRead = nil }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil)
	}()
	<-reading                         // the run is about to open the file
	time.Sleep(50 * time.Millisecond) // and is now blocked in the open

	noted := make(chan struct{})
	go func() { RequireFullVerify(t.TempDir()); close(noted) }()
	select {
	case <-noted:
	case <-time.After(3 * time.Second):
		t.Error("another datastore waited on this one's stalled file")
	}
	// Let the stalled read finish.
	w, err := os.OpenFile(file, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	<-done
}

// A run that reads everything uses no record, so a record file that cannot
// be read (here one whose open would block for ever) does not hold it up.
func TestAFullVerifyDoesNotWaitOnTheRecordFile(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	resetVerified()
	file := filepath.Join(e.dir, verifiedFile)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Skip("no fifo here: ", err)
	}
	done := make(chan *VerifyResult, 1)
	go func() {
		res, _ := RunVerifyWithSessions(e.dir, nil, nil, VerifyOptions{Full: true}, nil)
		done <- res
	}()
	select {
	case res := <-done:
		if res == nil || res.SnapshotsChecked != 1 {
			t.Fatalf("the full run did not read the backup: %+v", res)
		}
	case <-time.After(5 * time.Second):
		// Unblock the goroutine before failing.
		if w, err := os.OpenFile(file, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Fatal("a full verify waited on the record file")
	}
}

// A run that stops early with an error (here the chunk store is gone) is not
// followed by a run that skips the datastore on the strength of the clean
// run before it.
func TestAFailedRunIsNotFollowedByASkippedOne(t *testing.T) {
	e := newVerifiedEnv(t)
	e.backup("100", "2026-05-01T12:00:00Z", "one")
	e.run(dueIn30)
	if res := e.run(dueIn30); res.SnapshotsChecked != 0 || res.SnapshotsAlreadyVerified != 1 {
		t.Fatalf("setup: the second run was not skipped whole: %+v", res)
	}

	chunks := filepath.Join(e.dir, ".chunks")
	if err := os.Rename(chunks, chunks+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err != nil {
		t.Fatalf("setup: with nothing changed the run is still skipped whole, got %v", err)
	}
	// A job with a short re-verify age finds its record due, so its run is
	// a real one, and it fails. The change counter has not moved.
	e.clock = e.clock.Add(time.Hour)
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, VerifyOptions{ReverifyAfter: time.Minute}, nil); err == nil {
		t.Fatal("setup: a run on a datastore without its chunk store did not fail")
	}
	// The next run of the 30-day job would have been skipped before the failure.
	if _, err := RunVerifyWithSessions(e.dir, nil, nil, dueIn30, nil); err == nil {
		t.Fatal("the run after a failed one skipped the datastore")
	}
	if err := os.Rename(chunks+".away", chunks); err != nil {
		t.Fatal(err)
	}
}
