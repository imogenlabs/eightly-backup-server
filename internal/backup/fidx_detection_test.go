package backup

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
)

var fidxLogMu sync.Mutex

func captureFidxLog(fn func()) string {
	fidxLogMu.Lock()
	defer fidxLogMu.Unlock()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	fn()
	return buf.String()
}

// ENT-1 / T1499: an oversized .fidx header is rejected before allocation (EBS-108)
// AND must now emit a [SECURITY] event so an OOM-DoS probe is visible.
func TestReadFixedIndex_OversizeEmitsSecurityEvent(t *testing.T) {
	hdr := craftHeader(1, 1<<60, nil) // ~10^18 chunks claimed
	out := captureFidxLog(func() {
		if _, _, err := ReadFixedIndex(bytes.NewReader(hdr)); err == nil {
			t.Fatal("expected oversized .fidx to be rejected")
		}
	})
	if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "fidx.chunk_count_exceeded") {
		t.Fatalf("expected fidx.chunk_count_exceeded [SECURITY] event, got:\n%s", out)
	}
}
