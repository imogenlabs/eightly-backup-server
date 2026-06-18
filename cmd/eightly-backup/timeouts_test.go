package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

// EBS-110: newHTTPServer must set explicit, non-zero inbound timeouts. A default
// http.Server leaves them all at zero (infinite) and is vulnerable to slowloris.
func TestNewHTTPServer_TimeoutsSet(t *testing.T) {
	srv := newHTTPServer(":0", http.NewServeMux())
	if srv.ReadHeaderTimeout <= 0 {
		t.Errorf("ReadHeaderTimeout must be > 0, got %v", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout <= 0 {
		t.Errorf("ReadTimeout must be > 0, got %v", srv.ReadTimeout)
	}
	if srv.WriteTimeout <= 0 {
		t.Errorf("WriteTimeout must be > 0, got %v", srv.WriteTimeout)
	}
	if srv.IdleTimeout <= 0 {
		t.Errorf("IdleTimeout must be > 0, got %v", srv.IdleTimeout)
	}
	// ReadHeaderTimeout must be tight relative to the (generous) body timeout so
	// header trickles die fast while large uploads keep streaming.
	if srv.ReadHeaderTimeout >= srv.ReadTimeout {
		t.Errorf("ReadHeaderTimeout (%v) should be much smaller than ReadTimeout (%v)",
			srv.ReadHeaderTimeout, srv.ReadTimeout)
	}
}

// TestSlowloris_HeaderTrickleDropped is the sabotage-provable regression test for
// EBS-110. It stands up the real server, then a client trickles request-header
// bytes slower than ReadHeaderTimeout. With the timeout set the server tears the
// connection down before the headers complete (the read returns EOF/error). With
// the timeout zeroed (sabotage) the server waits forever and the client's slow
// write completes — the test then fails, proving the gate is real.
func TestSlowloris_HeaderTrickleDropped(t *testing.T) {
	srv := newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	// Cap the real timeout DOWN for a fast test, but only when it is already
	// positive. If the source sets ReadHeaderTimeout to 0 (the sabotage), we leave
	// it 0 — so the server hangs, the slow trickle completes, and this test fails.
	// That is what makes the gate sabotage-provable rather than self-fulfilling.
	if srv.ReadHeaderTimeout > 0 && srv.ReadHeaderTimeout > 300*time.Millisecond {
		srv.ReadHeaderTimeout = 300 * time.Millisecond
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go srv.Serve(ln)
	defer srv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Send the request line, then trickle header bytes one at a time, far slower
	// than ReadHeaderTimeout, never sending the terminating blank line.
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\n"); err != nil {
		t.Fatalf("initial write: %v", err)
	}

	// A connection that survives long enough to complete a slow header trickle is
	// the vulnerability. The slow trickle below spans ~1.5s, 5x ReadHeaderTimeout.
	trickleErr := make(chan error, 1)
	go func() {
		for i := 0; i < 15; i++ {
			if _, werr := conn.Write([]byte("X")); werr != nil {
				trickleErr <- werr
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		trickleErr <- nil // trickle completed without the server cutting us off
	}()

	// The server should close the connection once ReadHeaderTimeout fires. Detect
	// it either via the trickle write failing (broken pipe) or a read returning
	// EOF/error well before the full trickle would finish.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	readDone := make(chan error, 1)
	go func() {
		_, rerr := bufio.NewReader(conn).Read(buf)
		readDone <- rerr
	}()

	select {
	case rerr := <-readDone:
		// Server dropped (EOF) or responded with a 408 then closed — either way the
		// slowloris connection did not get to hang indefinitely. EOF/closed is the
		// expected signal that ReadHeaderTimeout fired.
		if rerr == nil {
			// Got an HTTP response (e.g. 408 Request Timeout) — also acceptable: the
			// server actively terminated the slow request rather than waiting.
			return
		}
		return
	case werr := <-trickleErr:
		if werr == nil {
			t.Fatal("slowloris header trickle completed without the server " +
				"dropping the connection — ReadHeaderTimeout did not fire (vulnerable)")
		}
		// Write failed => server closed the conn mid-trickle. Expected.
		return
	case <-time.After(3 * time.Second):
		t.Fatal("server never dropped the slow-header connection within 3s (vulnerable)")
	}
}
