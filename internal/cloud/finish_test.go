package cloud

import (
	"context"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// A cloud copy made before v0.1.15 can carry index.json without a file that
// sorts after it. The next push must notice and upload that file (EBS-211).
func TestFinishSnapshotUploadsFilesMissingFromACompleteCopy(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b", ObjectLockDays: 7}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	missing := tgt.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	delete(b.retain, missing)

	repaired, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts")
	if err != nil {
		t.Fatal(err)
	}
	if !repaired {
		t.Fatal("finishSnapshot reported nothing to do with root.files.fidx missing")
	}
	if _, ok := b.objects[missing]; !ok {
		t.Fatal("root.files.fidx was not uploaded")
	}
	if _, ok := b.retain[missing]; !ok {
		t.Fatal("the repaired file was not locked")
	}

	puts := len(b.puts)
	repaired, err = finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts")
	if err != nil || repaired {
		t.Fatalf("complete copy: repaired=%v err=%v, want false, nil", repaired, err)
	}
	if len(b.puts) != puts {
		t.Fatalf("complete copy uploaded %d objects, want none", len(b.puts)-puts)
	}
}

func TestFinishSnapshotReportsAFailedUpload(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b"}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	delete(b.objects, tgt.key("host", "node1", "ts", "root.files.fidx"))
	b.failSuf = "root.files.fidx"
	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err == nil {
		t.Fatal("a failed repair upload was not reported")
	}
}

// A repaired file is locked to the snapshot's existing deadline, not a new
// one (CodeRabbit on #151).
func TestFinishSnapshotKeepsTheSnapshotsDeadline(t *testing.T) {
	tickingClock(t)
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b", ObjectLockDays: 7}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	manifestUntil := b.retain[tgt.key("host", "node1", "ts", manifestName)]
	missing := tgt.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	delete(b.retain, missing)

	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err != nil {
		t.Fatal(err)
	}
	if got := b.retain[missing]; !got.Equal(manifestUntil) {
		t.Fatalf("repaired file locked until %s, want the snapshot's %s", got, manifestUntil)
	}
}

// If the snapshot's lock has already run out, the repair gives the snapshot a
// new deadline and moves the manifest and the other files to it.
func TestFinishSnapshotRenewsAnExpiredDeadlineForTheWholeSnapshot(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b", ObjectLockDays: 7}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-time.Hour)
	for k := range b.retain {
		b.retain[k] = expired
	}
	missing := tgt.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	delete(b.retain, missing)

	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err != nil {
		t.Fatal(err)
	}
	want := b.retain[missing]
	if !want.After(time.Now()) {
		t.Fatalf("repaired file not locked into the future: %s", want)
	}
	for _, name := range []string{manifestName, "disk.fidx"} {
		if got := b.retain[tgt.key("host", "node1", "ts", name)]; !got.Equal(want) {
			t.Errorf("%s locked until %s, want the snapshot's new %s", name, got, want)
		}
	}
	digests, err := bkp.SnapshotDigests(snapDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range digests {
		if got := b.retain[tgt.key("chunks", d)]; !got.Equal(want) {
			t.Errorf("chunk %s locked until %s, want the snapshot's new %s", d[:12], got, want)
		}
	}
}

// A renewal that fails must leave the missing file missing, so the next push
// finds the snapshot again (CodeRabbit on #151).
func TestFinishSnapshotRenewsBeforeUploading(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b", ObjectLockDays: 7}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	for k := range b.retain {
		b.retain[k] = time.Now().Add(-time.Hour)
	}
	missing := tgt.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	digests, _ := bkp.SnapshotDigests(snapDir)
	b.failRetention = tgt.key("chunks", digests[0])

	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err == nil {
		t.Fatal("a failed renewal was not reported")
	}
	if _, ok := b.objects[missing]; ok {
		t.Fatal("the missing file was uploaded although the renewal failed")
	}
	if b.retain[tgt.key("host", "node1", "ts", manifestName)].After(time.Now()) {
		t.Fatal("the manifest was renewed before its chunks, so the next push would skip the renewal")
	}

	// The next push finishes the job.
	b.failRetention = ""
	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err != nil {
		t.Fatal(err)
	}
	want := b.retain[tgt.key("host", "node1", "ts", manifestName)]
	if !want.After(time.Now()) {
		t.Fatal("the retry did not renew the manifest")
	}
	for _, d := range digests {
		if got := b.retain[tgt.key("chunks", d)]; !got.Equal(want) {
			t.Errorf("chunk %s locked until %s after the retry, want %s", d[:12], got, want)
		}
	}
	if _, ok := b.objects[missing]; !ok {
		t.Fatal("the retry did not upload the missing file")
	}
}

// A lookup that fails for any reason but "not found" stops the repair instead
// of rewriting a file that may be there (CodeRabbit on #151).
func TestFinishSnapshotDoesNotTreatAStatErrorAsMissing(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b"}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	b.failStat = tgt.key("host", "node1", "ts", "root.files.fidx")
	puts := len(b.puts)
	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err == nil {
		t.Fatal("a failed lookup was not reported")
	}
	if len(b.puts) != puts {
		t.Fatal("a file was rewritten after a failed lookup")
	}
}

// A live manifest lock does not prove the rest of the snapshot shares it: an
// older copy can carry earlier deadlines on its files and chunks. A repair
// brings them up to the manifest's (CodeRabbit on #151).
func TestFinishSnapshotBringsOlderLocksUpToTheManifests(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b", ObjectLockDays: 7}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	manifestUntil := b.retain[tgt.key("host", "node1", "ts", manifestName)]
	digests, _ := bkp.SnapshotDigests(snapDir)
	early := manifestUntil.Add(-48 * time.Hour)
	b.retain[tgt.key("chunks", digests[0])] = early
	b.retain[tgt.key("host", "node1", "ts", "disk.fidx")] = early
	missing := tgt.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	delete(b.retain, missing)

	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{tgt.key("chunks", digests[0]), tgt.key("host", "node1", "ts", "disk.fidx"), missing} {
		if got := b.retain[key]; !got.Equal(manifestUntil) {
			t.Errorf("%s locked until %s, want the manifest's %s", key, got, manifestUntil)
		}
	}
}

// If the manifest's lock cannot be read, the repair stops before it changes or
// uploads anything (CodeRabbit on #151).
func TestFinishSnapshotStopsWhenTheManifestsLockCannotBeRead(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b", ObjectLockDays: 7}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	missing := tgt.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	b.failGetRetention = tgt.key("host", "node1", "ts", manifestName)
	puts := len(b.puts)
	if _, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err == nil {
		t.Fatal("an unreadable manifest lock was not reported")
	}
	if len(b.puts) != puts {
		t.Fatal("a file was uploaded although the manifest's lock was unknown")
	}
}

// Turning the target's lock off does not strip a repaired file of the lock its
// snapshot still has (CodeRabbit on #151).
func TestFinishSnapshotKeepsALiveLockWhenLockingIsTurnedOff(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	locked := Target{Bucket: "b", ObjectLockDays: 7}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, locked, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	manifestUntil := b.retain[locked.key("host", "node1", "ts", manifestName)]
	missing := locked.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	delete(b.retain, missing)

	off := locked
	off.ObjectLockDays = 0
	if _, err := finishSnapshot(ctx, b, off, snapDir, "host", "node1", "ts"); err != nil {
		t.Fatal(err)
	}
	if got := b.retain[missing]; !got.Equal(manifestUntil) {
		t.Fatalf("repaired file locked until %v, want the manifest's %s", got, manifestUntil)
	}
}

// With locking off and nothing locked, a repair uploads plainly.
func TestFinishSnapshotWithoutLocksUploadsPlainly(t *testing.T) {
	_, snapDir, cs := testSnapshot(t)
	tgt := Target{Bucket: "b"}
	b := newFakeBucket()
	ctx := context.Background()
	if err := pushSnapshot(ctx, b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
		t.Fatal(err)
	}
	missing := tgt.key("host", "node1", "ts", "root.files.fidx")
	delete(b.objects, missing)
	if repaired, err := finishSnapshot(ctx, b, tgt, snapDir, "host", "node1", "ts"); err != nil || !repaired {
		t.Fatalf("repaired=%v err=%v", repaired, err)
	}
	if _, ok := b.retain[missing]; ok {
		t.Fatal("a file was locked although nothing in the snapshot was")
	}
}
