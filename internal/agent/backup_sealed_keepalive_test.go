package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func countCheckChunksReqs(srv *fakeSealedServer) int {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	n := 0
	for _, r := range srv.reqs {
		if strings.HasSuffix(r.DecodedPath, "/check-chunks") {
			n++
		}
	}
	return n
}

func TestSealedPieceStream_KeepsSessionAliveDuringRepeatedPieces(t *testing.T) {
	savedInterval := sealedKeepaliveInterval
	t.Cleanup(func() { sealedKeepaliveInterval = savedInterval })
	sealedKeepaliveInterval = 15 * time.Millisecond

	srv, cfg := newFakeSealedServer(t)
	c := newBackupClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	sid, err := c.CreateSession(cfg.Datastore, "host", cfg.BackupID, time.Now().UTC().Format(time.RFC3339), chunkfmt.PathFormatSealed)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	var k chunkfmt.SealKey
	for i := range k {
		k[i] = byte(i + 3)
	}

	stream := startSealedPieceStream(c, sid, k)

	// Feed repeated zero-filled blocks that compress/dedup to a tiny handful of
	// identical pieces (far below uploadBatchBytes), spaced across multiple
	// keepalive intervals.
	zeros := make([]byte, 4<<20)
	for i := 0; i < 4; i++ {
		if _, err := stream.pw.Write(zeros); err != nil {
			t.Fatalf("write burst %d: %v", i, err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Even before finish() is called, the stream must have contacted the server
	// more than once: first flushing the pending batch, then keeping the session
	// alive while reading only already-known pieces.
	beforeFinish := countCheckChunksReqs(srv)
	if beforeFinish < 2 {
		_ = stream.finish(nil)
		t.Fatalf("server saw only %d check-chunks call(s) before finish; want >= 2 to keep long repeated reads alive", beforeFinish)
	}

	if err := stream.finish(nil); err != nil {
		t.Fatalf("stream.finish: %v", err)
	}

	// Deduplication must still hold: every distinct piece uploaded at most once.
	srv.mu.Lock()
	for id, count := range srv.chunkUploads {
		if count != 1 {
			t.Errorf("piece %s uploaded %d times, want 1", id[:12], count)
		}
	}
	srv.mu.Unlock()
}
