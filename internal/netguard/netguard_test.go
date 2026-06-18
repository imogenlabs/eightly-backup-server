package netguard

import (
	"context"
	"net"
	"strings"
	"testing"
)

func testCtx() context.Context { return context.Background() }

func TestCheckIPBlocksDangerousRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1",       // loopback
		"169.254.169.254", // cloud metadata
		"10.1.2.3",        // RFC1918
		"172.16.5.5",      // RFC1918
		"192.168.1.1",     // RFC1918
		"100.64.0.1",      // CGNAT
		"0.0.0.0",         // unspecified
		"::1",             // IPv6 loopback
		"fe80::1",         // IPv6 link-local
		"fd00::1",         // IPv6 ULA
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test IP %q", s)
		}
		if err := CheckIP(ip, false); err == nil {
			t.Errorf("CheckIP(%s) should be blocked", s)
		}
		// allow_private opt-in lets it through.
		if err := CheckIP(ip, true); err != nil {
			t.Errorf("CheckIP(%s, allowPrivate) should pass: %v", s, err)
		}
	}
}

func TestCheckIPAllowsPublic(t *testing.T) {
	pub := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"}
	for _, s := range pub {
		ip := net.ParseIP(s)
		if err := CheckIP(ip, false); err != nil {
			t.Errorf("CheckIP(%s) should pass: %v", s, err)
		}
	}
}

func TestValidateHostLiteralIPs(t *testing.T) {
	if err := ValidateHost("169.254.169.254", false); err == nil {
		t.Error("metadata IP literal must be refused")
	}
	if err := ValidateHost("8.8.8.8", false); err != nil {
		t.Errorf("public IP literal must pass: %v", err)
	}
	if err := ValidateHost("192.168.0.5", false); err == nil {
		t.Error("RFC1918 literal must be refused")
	}
	if err := ValidateHost("192.168.0.5", true); err != nil {
		t.Errorf("RFC1918 with allow_private must pass: %v", err)
	}
}

func TestValidateHostLocalhostResolves(t *testing.T) {
	// localhost resolves to 127.0.0.1 / ::1 — must be refused without opt-in.
	if err := ValidateHost("localhost", false); err == nil {
		t.Error("localhost must be refused (resolves to loopback)")
	}
}

func TestValidateURL(t *testing.T) {
	cases := []struct {
		url     string
		blocked bool
	}{
		{"http://169.254.169.254/latest/meta-data/", true},
		{"http://127.0.0.1:8007/admin", true},
		{"https://10.0.0.1/hook", true},
		{"http://localhost/x", true},
		{"https://8.8.8.8/", false},
	}
	for _, c := range cases {
		err := ValidateURL(c.url, false)
		if c.blocked && err == nil {
			t.Errorf("ValidateURL(%q) should be blocked", c.url)
		}
		// For the public case we only assert it is not wrongly classed as a
		// blocked range (DNS may be unavailable in a sandbox).
		if !c.blocked && err != nil && strings.Contains(err.Error(), "blocked range") {
			t.Errorf("ValidateURL(%q) wrongly blocked: %v", c.url, err)
		}
	}
}

func TestValidateEndpoint(t *testing.T) {
	if err := ValidateEndpoint("127.0.0.1:9000", false); err == nil {
		t.Error("loopback S3 endpoint must be refused")
	}
	if err := ValidateEndpoint("s3.us-west-004.backblazeb2.com", false); err != nil {
		// This requires DNS; tolerate resolver failure in sandboxed CI but not a
		// false block.
		if strings.Contains(err.Error(), "blocked range") {
			t.Errorf("public S3 endpoint wrongly blocked: %v", err)
		}
	}
}

func TestValidateURLNoHost(t *testing.T) {
	if err := ValidateURL("not a url with spaces ://", false); err == nil {
		t.Error("malformed URL should error")
	}
}

func TestDialerRefusesBlockedLiteral(t *testing.T) {
	dial := Dialer(false)
	_, err := dial(testCtx(), "tcp", "169.254.169.254:80")
	if err == nil {
		t.Error("dialer must refuse the metadata IP")
	}
	if err != nil && !strings.Contains(err.Error(), "blocked range") {
		t.Errorf("expected blocked-range error, got: %v", err)
	}
}

func TestDialerAllowPrivateSkipsCheck(t *testing.T) {
	// With allowPrivate, the dialer should attempt the connection (and fail with
	// a connection error, not a block error).
	dial := Dialer(true)
	_, err := dial(testCtx(), "tcp", "127.0.0.1:1") // nothing listening
	if err != nil && strings.Contains(err.Error(), "blocked range") {
		t.Errorf("allowPrivate dialer should not block: %v", err)
	}
}
