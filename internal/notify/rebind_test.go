package notify

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// TestSMTPRebind_DialTimeInternalRejected is the sabotage-provable regression
// test for EBS-111. The old sendSMTP validated the host once (validate-time) and
// then let smtp.SendMail re-dial through an un-guarded path — so a hostname that
// looked safe at validate-time could be re-pointed at an internal IP by the time
// the SMTP connection was actually dialed (a DNS rebind). The fix pins the dial
// to a netguard.CheckIP-validated IP at dial time.
//
// The test exercises sendSMTP DIRECTLY (not Send) on purpose: Send's top-level
// netguard.ValidateURL is the *validate-time* check that the rebind defeats, so
// going through it would let the test pass for the wrong reason (the bogus
// hostname failing real DNS). Calling sendSMTP isolates the *dial-time* guard,
// which is the actual EBS-111 fix.
//
// We model the rebind by making the dial-time resolver return loopback for a
// validate-safe-looking hostname, with a real loopback SMTP listener standing
// by. Guard present => the dial is refused before connecting and the listener
// never accepts. Sabotage (remove the CheckIP loop in dialSMTP) => the internal
// dial succeeds, accept() fires, and this test fails — proving the gate is real.
func TestSMTPRebind_DialTimeInternalRejected(t *testing.T) {
	// A real internal service we must NOT be allowed to reach.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())

	accepted := make(chan struct{}, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		c.Close()
		accepted <- struct{}{}
	}()

	// Rebind: a validate-safe-looking host that resolves to loopback at dial time.
	loopback := net.ParseIP("127.0.0.1")
	origLookup := smtpLookupIP
	smtpLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{loopback}, nil
	}
	defer func() { smtpLookupIP = origLookup }()

	endpoint := "smtp://rebind.example.test:" + portStr + "/?from=a@b.test&to=c@d.test"

	// allowPrivate=false: the dial-time guard must refuse the loopback target.
	err = sendSMTP(endpoint, false, "subject", "body")
	if err == nil {
		t.Fatal("EBS-111: SMTP send to a host that rebinds to 127.0.0.1 was NOT " +
			"rejected — the dial-time netguard.CheckIP did not fire (vulnerable)")
	}
	if !strings.Contains(err.Error(), "rejected") && !strings.Contains(err.Error(), "blocked range") {
		t.Fatalf("expected a netguard rejection error, got: %v", err)
	}

	// The internal listener must never have been reached.
	select {
	case <-accepted:
		t.Fatal("EBS-111: the internal SMTP listener accepted a connection — the " +
			"rebind dial reached an internal service (vulnerable)")
	default:
	}
}

// TestSMTPRebind_DialReachesListenerWhenAllowed confirms the loopback listener
// in the rebind test is genuinely reachable, so the rejection above is the guard
// doing its job and not an unrelated failure. With allowPrivate=true the guard is
// intentionally bypassed and the dial does reach the listener.
func TestSMTPRebind_DialReachesListenerWhenAllowed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())

	accepted := make(chan struct{}, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		c.Close()
		accepted <- struct{}{}
	}()

	loopback := net.ParseIP("127.0.0.1")
	origLookup := smtpLookupIP
	smtpLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{loopback}, nil
	}
	defer func() { smtpLookupIP = origLookup }()

	endpoint := "smtp://rebind.example.test:" + portStr + "/?from=a@b.test&to=c@d.test"

	// allowPrivate=true => guard bypassed => the dial reaches the loopback listener.
	_ = sendSMTP(endpoint, true, "subject", "body") // handshake error is fine
	// Block (with a generous timeout) rather than a non-blocking default: the
	// accept goroutine runs concurrently with sendSMTP, so a bare select/default
	// races it and flakes when accept() hasn't fired yet. The dial WILL reach the
	// listener (guard bypassed); we only need to wait for the accept to register.
	select {
	case <-accepted:
		// Good: the listener was reachable, so the rejection in the other test is
		// the guard, not an unreachable target.
	case <-time.After(5 * time.Second):
		t.Fatal("loopback SMTP listener was never reached even with allowPrivate=true; " +
			"the rebind harness is not exercising a real dial")
	}
}
