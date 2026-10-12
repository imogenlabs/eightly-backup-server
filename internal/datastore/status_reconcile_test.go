package datastore

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

func TestStatusMatchesTheDirectoriesAfterReconcile(t *testing.T) {
	dir := t.TempDir()
	cs := bkp.NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatal(err)
	}
	var digests []string
	for _, s := range []string{"one", "two", "three"} {
		h := sha256.Sum256([]byte(s))
		d := hex.EncodeToString(h[:])
		if _, err := cs.PutChunk(d, []byte(s)); err != nil {
			t.Fatal(err)
		}
		digests = append(digests, d)
	}
	idx, _ := bkp.OpenChunkIndex(dir)
	if err := idx.Delete(digests[:1]); err != nil {
		t.Fatal(err)
	}
	if c, _ := scanChunkStats(dir); c != 2 {
		t.Fatalf("setup: status reads %d chunks, want the under-count of 2", c)
	}
	if _, err := bkp.ReconcileChunkIndex(dir); err != nil {
		t.Fatal(err)
	}
	wc, wb := walkChunkStats(dir)
	if c, b := scanChunkStats(dir); c != wc || b != wb || c != 3 {
		t.Errorf("status %d chunks %d bytes, directories %d chunks %d bytes", c, b, wc, wb)
	}
}
