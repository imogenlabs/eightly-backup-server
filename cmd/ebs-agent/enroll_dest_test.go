package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The one-time enrollment token is spent only once the destination is known
// to take the private token file: a destination that cannot (a folder that is
// not there here; on Windows also a FAT or exFAT drive) is refused first.
func TestEnrollRefusesBeforeSpendingTheTokenWhenTheDestinationCannotTakeIt(t *testing.T) {
	t.Setenv("EBS_AGENT_CONFIG_DIR", t.TempDir())
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"data":{"token":"issued-api-token"}}`))
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	out := filepath.Join(t.TempDir(), "missing", "token")
	var stdout, stderr bytes.Buffer
	code := run([]string{"enroll", "-server", host, "-port", port, "-token", "enrollment-token", "-out", out}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "write token") {
		t.Fatalf("want a refusal to write the token: %d %q", code, stderr.String())
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("the enrollment token was sent to the server %d time(s) before the destination was checked", n)
	}
}
