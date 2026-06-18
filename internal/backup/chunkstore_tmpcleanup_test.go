package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// TestCleanupTmpFiles_RemovesHexSuffixOrphan is the EBS-117 regression gate.
// Temp chunks are written as "<digest>.tmp.<hex>" (writeStored), but the old
// cleanup matched only names ending exactly ".tmp", so the real orphans leaked
// forever. This asserts the orphan is reaped and a real chunk is left intact.
// Sabotage: revert isTmpName to strings.HasSuffix(name, ".tmp") and this goes RED.
func TestCleanupTmpFiles_RemovesHexSuffixOrphan(t *testing.T) {
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}

	// Store a real chunk so we have a genuine <digest> file to protect.
	data := []byte("real chunk payload")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if _, err := cs.PutChunk(digest, data); err != nil {
		t.Fatalf("put chunk: %v", err)
	}
	realPath, err := cs.chunkPath(digest)
	if err != nil {
		t.Fatalf("chunk path: %v", err)
	}
	if _, err := os.Stat(realPath); err != nil {
		t.Fatalf("real chunk missing after put: %v", err)
	}

	// Plant a leaked temp file in the SAME bucket, matching the real shape
	// "<digest>.tmp.<hex>".
	orphan := realPath + ".tmp." + "deadbeefcafe1234"
	if err := os.WriteFile(orphan, []byte("orphaned in-flight bytes"), 0600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}

	cleaned := cs.CleanupTmpFiles()
	if cleaned != 1 {
		t.Fatalf("expected 1 cleaned tmp file, got %d", cleaned)
	}

	// Orphan gone.
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan .tmp.<hex> not removed: stat err=%v", err)
	}
	// Real chunk preserved.
	if _, err := os.Stat(realPath); err != nil {
		t.Fatalf("real chunk was deleted by cleanup: %v", err)
	}
}

// TestEnumerationSkipsTmpOrphan confirms Stats and ListAllDigests do not count or
// return a leaked "<digest>.tmp.<hex>" file as a real chunk (EBS-117 follow-on).
func TestEnumerationSkipsTmpOrphan(t *testing.T) {
	dir := t.TempDir()
	cs := NewChunkStore(dir)
	if err := cs.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}

	data := []byte("real chunk payload 2")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if _, err := cs.PutChunk(digest, data); err != nil {
		t.Fatalf("put chunk: %v", err)
	}
	realPath, _ := cs.chunkPath(digest)
	orphan := realPath + ".tmp." + "00112233aabbccdd"
	if err := os.WriteFile(orphan, []byte("junk"), 0600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}

	if got := cs.Stats().TotalChunks; got != 1 {
		t.Fatalf("Stats counted tmp orphan: TotalChunks=%d want 1", got)
	}
	digs, err := cs.ListAllDigests()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(digs) != 1 || digs[0] != digest {
		t.Fatalf("ListAllDigests returned unexpected set: %v", digs)
	}
	// Sanity: the orphan really did live in a bucket dir, not elsewhere.
	if filepath.Dir(orphan) != filepath.Dir(realPath) {
		t.Fatalf("test setup error: orphan not co-located with chunk")
	}
}
