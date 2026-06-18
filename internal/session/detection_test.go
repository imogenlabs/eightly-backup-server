package session

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

var sessLogMu sync.Mutex

func captureSessLog(fn func()) string {
	sessLogMu.Lock()
	defer sessLogMu.Unlock()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	fn()
	return buf.String()
}

// ENT-1 / T1006: a traversal/separator in backup_id is rejected (EBS-112) and
// must now emit a [SECURITY] event attributed to the owner.
func TestSession_BackupIDRejectEmitsSecurityEvent(t *testing.T) {
	sm, _ := testSessionManager(t)
	out := captureSessLog(func() {
		_, err := sm.CreateForOwner("teststore", "vm", "../escape", time.Now(), "mallory")
		if err == nil {
			t.Fatal("expected traversal backup_id to be rejected")
		}
	})
	if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "session.backup_id_rejected") {
		t.Fatalf("expected session.backup_id_rejected [SECURITY] event, got:\n%s", out)
	}
	if !strings.Contains(out, "mallory") {
		t.Fatalf("event must attribute the owner, got:\n%s", out)
	}
}
