package netguard

import (
	"bytes"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
)

var ngLogMu sync.Mutex

func captureNGLog(fn func()) string {
	ngLogMu.Lock()
	defer ngLogMu.Unlock()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	fn()
	return buf.String()
}

// ENT-1 / T1090: a blocked SSRF egress target (metadata IP) is rejected (existing)
// AND must now emit a [SECURITY] server-side event naming the blocked IP.
func TestNetguard_SSRFBlockEmitsSecurityEvent(t *testing.T) {
	out := captureNGLog(func() {
		if err := CheckIP(net.ParseIP("169.254.169.254"), false); err == nil {
			t.Fatal("expected metadata IP to be blocked")
		}
	})
	if !strings.Contains(out, "[SECURITY]") || !strings.Contains(out, "netguard.ssrf_blocked") {
		t.Fatalf("expected netguard.ssrf_blocked [SECURITY] event, got:\n%s", out)
	}
	if !strings.Contains(out, "169.254.169.254") {
		t.Fatalf("event must name the blocked IP, got:\n%s", out)
	}
}
