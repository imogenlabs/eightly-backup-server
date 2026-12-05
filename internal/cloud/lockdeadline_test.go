package cloud

import (
	"context"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// tickingClock makes every reading of the clock one second later than the
// last, so an upload that asks the clock per object gets a different deadline
// for each one.
func tickingClock(t *testing.T) {
	t.Helper()
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var n time.Duration
	now = func() time.Time {
		n += time.Second
		return start.Add(n)
	}
	t.Cleanup(func() { now = time.Now })
}

// Every object a snapshot references must stay locked at least as long as its
// manifest, whether the chunk was uploaded now or was already in the bucket
// (EBS-210).
func TestSnapshotObjectsShareOneLockDeadline(t *testing.T) {
	for _, chunkInBucket := range []bool{false, true} {
		name := "new chunk"
		if chunkInBucket {
			name = "chunk already in bucket"
		}
		t.Run(name, func(t *testing.T) {
			tickingClock(t)
			_, snapDir, cs := testSnapshot(t)
			tgt := Target{Bucket: "b", ObjectLockDays: 7}
			b := newFakeBucket()
			digests, err := bkp.SnapshotDigests(snapDir)
			if err != nil {
				t.Fatal(err)
			}
			if chunkInBucket {
				key := tgt.key("chunks", digests[0])
				b.objects[key] = []byte("x")
				b.retain[key] = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
			}

			if err := pushSnapshot(context.Background(), b, cs, tgt, snapDir, "host", "node1", "ts", &PushResult{}); err != nil {
				t.Fatal(err)
			}
			manifestUntil, ok := b.retain[tgt.key("host", "node1", "ts", manifestName)]
			if !ok {
				t.Fatal("manifest was not locked")
			}
			keys := []string{tgt.key("chunks", digests[0]), tgt.key("host", "node1", "ts", "disk.fidx"), tgt.key("host", "node1", "ts", "root.files.fidx")}
			for _, key := range keys {
				until, ok := b.retain[key]
				if !ok {
					t.Fatalf("%s was not locked", key)
				}
				if until.Before(manifestUntil) {
					t.Errorf("%s unlocks at %s, before its manifest at %s", key, until, manifestUntil)
				}
			}
		})
	}
}
