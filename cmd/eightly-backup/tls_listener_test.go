package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/config"
	"github.com/imogenlabs/eightly-backup-server/internal/tlspin"
)

func TestSharedPortHTTPAndTLS(t *testing.T) {
	for _, off := range []bool{false, true} {
		t.Run(map[bool]string{false: "TLS", true: "plain-only"}[off], func(t *testing.T) {
			t.Setenv("EBS_CONFIG_DIR", t.TempDir())
			t.Setenv("EBS_TLS", "")
			if off {
				t.Setenv("EBS_TLS", "off")
			}
			cert, err := config.LoadServerCertificate()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := newHTTPServer("", securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "same answer") })))
			ln := newProtocolListener(raw, cert, 100*time.Millisecond, 2, srv.ConnState)
			go srv.Serve(ln)
			t.Cleanup(func() { srv.Close() })
			// Two idle sniffers must expire without starving a real request or escaping the tracker.
			idle1, _ := net.Dial("tcp", raw.Addr().String())
			defer idle1.Close()
			idle2, _ := net.Dial("tcp", raw.Addr().String())
			defer idle2.Close()
			if !off {
				idle2.Write([]byte{0x16})
			}
			tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
			if cert != nil {
				tlsCfg, _ = tlspin.New(tlspin.Fingerprint(cert.Certificate[0]), "127.0.0.1", nil)
			}
			client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
			defer client.CloseIdleConnections()
			for _, scheme := range []string{"http", "https"} {
				resp, err := client.Get(scheme + "://" + raw.Addr().String() + "/hello")
				if off && scheme == "https" {
					if err == nil {
						resp.Body.Close()
						t.Fatal("TLS worked when disabled")
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if string(body) != "same answer" || resp.Header.Get("X-Frame-Options") != "DENY" {
					t.Fatalf("response: %s %v", body, resp.Header)
				}
				if scheme == "https" && (resp.TLS == nil || resp.Header.Get("Strict-Transport-Security") == "") {
					t.Fatal("TLS not recognized by HTTP server")
				}
				if scheme == "http" && resp.Header.Get("Strict-Transport-Security") != "" {
					t.Fatal("plain HTTP headers changed")
				}
			}
		})
	}
}

func TestProtocolSniffDeadlineAndTracking(t *testing.T) {
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	cert, err := config.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracker := newTimeoutDropTracker()
	srv := newHTTPServer("", http.NewServeMux())
	srv.ConnState = tracker.connState
	srv.ReadHeaderTimeout = 80 * time.Millisecond
	ln := newProtocolListener(raw, cert, 80*time.Millisecond, 2, srv.ConnState)
	go srv.Serve(ln)
	defer srv.Close()
	for _, prefix := range [][]byte{nil, {0x16}, {'G'}} {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if len(prefix) > 0 {
			c.Write(prefix)
		}
		c.SetReadDeadline(time.Now().Add(time.Second))
		_, err = c.Read(make([]byte, 256))
		c.Close()
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("partial connection outlived server deadline")
		}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		tracker.mu.Lock()
		n, drops := len(tracker.progress), tracker.drops
		tracker.mu.Unlock()
		if n == 0 && drops >= 3 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("partial connections escaped connection-state tracking")
}

type transientAcceptError struct{}

func (transientAcceptError) Error() string   { return "temporary descriptor exhaustion" }
func (transientAcceptError) Timeout() bool   { return false }
func (transientAcceptError) Temporary() bool { return true }

type transientListener struct {
	net.Listener
	failed bool
}

func (l *transientListener) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, transientAcceptError{}
	}
	return l.Listener.Accept()
}

func TestProtocolListenerRetriesTemporaryAcceptError(t *testing.T) {
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	cert, err := config.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "still serving") }))
	go srv.Serve(newProtocolListener(&transientListener{Listener: raw}, cert, time.Second, 2, srv.ConnState))
	defer srv.Close()
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://" + raw.Addr().String())
	if err != nil {
		t.Fatalf("temporary accept error killed service: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "still serving" {
		t.Fatal(string(body))
	}
}

func TestProtocolListenerKeepsAcceptTimeHeaderBudget(t *testing.T) {
	for _, prefix := range []byte{'G', 0x16} {
		t.Run(fmt.Sprintf("first-byte-%x", prefix), func(t *testing.T) {
			t.Setenv("EBS_CONFIG_DIR", t.TempDir())
			t.Setenv("EBS_TLS", "")
			cert, err := config.LoadServerCertificate()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			budget := 400 * time.Millisecond
			srv := newHTTPServer("", http.NewServeMux())
			srv.ReadHeaderTimeout = budget
			accepted := make(chan struct{}, 1)
			state := srv.ConnState
			srv.ConnState = func(c net.Conn, s http.ConnState) {
				state(c, s)
				if s == http.StateNew {
					select {
					case accepted <- struct{}{}:
					default:
					}
				}
			}
			go srv.Serve(newProtocolListener(raw, cert, budget, 2, srv.ConnState))
			defer srv.Close()
			c, err := net.Dial("tcp", raw.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			select {
			case <-accepted:
			case <-time.After(time.Second):
				t.Fatal("connection not admitted")
			}
			time.Sleep(3 * budget / 4)
			c.Write([]byte{prefix})
			c.SetReadDeadline(time.Now().Add(budget / 2))
			_, err = c.Read(make([]byte, 256))
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("first byte restarted header/handshake timeout budget")
			}
		})
	}
}

func TestProtocolListenerKeepsBodyAndKeepAliveTimeouts(t *testing.T) {
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	cert, err := config.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Write(body)
	}))
	srv.ReadHeaderTimeout = 100 * time.Millisecond
	go srv.Serve(newProtocolListener(raw, cert, 100*time.Millisecond, 2, srv.ConnState))
	defer srv.Close()
	tlsCfg, _ := tlspin.New(tlspin.Fingerprint(cert.Certificate[0]), "127.0.0.1", nil)
	for _, scheme := range []string{"http", "https"} {
		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
		for range 2 {
			read, write := io.Pipe()
			go func() { time.Sleep(200 * time.Millisecond); write.Write([]byte("slow body")); write.Close() }()
			resp, err := client.Post(scheme+"://"+raw.Addr().String(), "application/octet-stream", read)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || string(body) != "slow body" {
				t.Fatalf("body/keepalive deadline changed: %d %s", resp.StatusCode, body)
			}
		}
		client.CloseIdleConnections()
	}
}

func TestProtocolListenerBoundsPendingInspections(t *testing.T) {
	t.Setenv("EBS_CONFIG_DIR", t.TempDir())
	t.Setenv("EBS_TLS", "")
	cert, err := config.LoadServerCertificate()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracker := newTimeoutDropTracker()
	ln := newProtocolListener(raw, cert, time.Second, 2, tracker.connState).(*protocolListener)
	defer ln.Close()
	clients := make([]net.Conn, 0, 3)
	for range 3 {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
		defer c.Close()
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		tracker.mu.Lock()
		count := len(tracker.progress)
		tracker.mu.Unlock()
		if count == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	tracker.mu.Lock()
	count := len(tracker.progress)
	tracker.mu.Unlock()
	if count != 2 {
		t.Fatalf("want 2 admitted inspection connections, got %d", count)
	}
	ln.mu.Lock()
	pending := len(ln.pending)
	ln.mu.Unlock()
	if pending != 2 {
		t.Fatalf("inspection limit bypassed: %d", pending)
	}
	clients[0].Close()
	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		found := false
		tracker.mu.Lock()
		for c := range tracker.progress {
			if c.RemoteAddr().String() == clients[2].LocalAddr().String() {
				found = true
			}
		}
		tracker.mu.Unlock()
		if found {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("inspection slot was not released after a client closed")
}
