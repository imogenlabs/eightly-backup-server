// Package netguard is the shared egress guard against server-side request
// forgery (SSRF). EBS makes outbound connections to user-supplied targets —
// sync remotes, S3/B2 cloud endpoints, and notification webhooks/Gotify/SMTP —
// so an unvalidated target lets any user who can save config reach internal
// services: loopback admin panels, RFC1918 hosts, and the cloud metadata
// endpoint (169.254.169.254) that hands out instance credentials.
//
// The guard resolves a host and refuses any target that resolves to a
// loopback, link-local, unique-local, or private (RFC1918 / RFC4193) address
// unless the caller explicitly opts in with allowPrivate. To defeat
// DNS-rebinding (validate one IP, connect to another), Dialer pins the
// connection to a freshly validated IP at dial time.
package netguard

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// blockedNets are the IP ranges denied unless allowPrivate is set.
var blockedNets = func() []*net.IPNet {
	cidrs := []string{
		"127.0.0.0/8",    // IPv4 loopback
		"10.0.0.0/8",     // RFC1918
		"172.16.0.0/12",  // RFC1918
		"192.168.0.0/16", // RFC1918
		"169.254.0.0/16", // link-local incl. cloud metadata (169.254.169.254)
		"100.64.0.0/10",  // CGNAT / carrier-grade NAT
		"::1/128",        // IPv6 loopback
		"fe80::/10",      // IPv6 link-local
		"fc00::/7",       // IPv6 unique-local (RFC4193)
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("netguard: bad CIDR " + c) // compile-time constant list
		}
		out = append(out, n)
	}
	return out
}()

// ipBlocked reports whether ip falls in a denied range (loopback, link-local,
// unique-local, or private). Unspecified addresses (0.0.0.0, ::) are also
// blocked since they can route to local services.
func ipBlocked(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckIP returns an error if ip is in a denied range and allowPrivate is false.
// A blocked address is the canonical SSRF signal (loopback / link-local /
// metadata / RFC1918), so it emits a server-side [SECURITY] event in addition
// to returning the error to the caller (T1090). Every egress decision funnels
// through here — ValidateHost/ValidateURL/ValidateEndpoint and the dial-time
// rebind pin in Dialer — so this is the one place that sees the blocked host.
func CheckIP(ip net.IP, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	if ipBlocked(ip) {
		log.Printf("[SECURITY] netguard.ssrf_blocked ip=%s reason=%q",
			ip, "egress to loopback/link-local/private/metadata range")
		return fmt.Errorf("target address %s is in a blocked range (loopback/link-local/private); enable allow_private to permit it", ip)
	}
	return nil
}

// ValidateHost resolves host (a bare hostname or IP, no scheme/port) and fails
// if it does not resolve or if any resolved address is in a denied range.
// Blocking when ANY address is private prevents a multi-record host from
// slipping a private IP past the check.
func ValidateHost(host string, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("empty host")
	}
	if ip := net.ParseIP(host); ip != nil {
		return CheckIP(ip, allowPrivate)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("%q resolved to no addresses", host)
	}
	for _, ip := range ips {
		if err := CheckIP(ip, allowPrivate); err != nil {
			return err
		}
	}
	return nil
}

// ValidateURL parses rawURL and validates its host. It accepts http(s), as well
// as smtp/smtps and gotify-style URLs (any scheme with a host).
func ValidateURL(rawURL string, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL %q has no host", rawURL)
	}
	return ValidateHost(host, allowPrivate)
}

// ValidateEndpoint validates a host[:port] endpoint string (as used by the S3
// client, which takes no scheme).
func ValidateEndpoint(endpoint string, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	endpoint = strings.TrimSpace(endpoint)
	host := endpoint
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	return ValidateHost(host, allowPrivate)
}

// Dialer returns a DialContext that validates and pins the connection's
// destination IP at dial time, closing the DNS-rebinding window between
// validation and connection. When allowPrivate is true it falls back to a
// plain dialer.
func Dialer(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate {
			return d.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("netguard: bad dial address %q: %w", addr, err)
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			resolved, rerr := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if rerr != nil {
				return nil, fmt.Errorf("netguard: resolve %q: %w", host, rerr)
			}
			ips = resolved
		}
		// Connect to the first address that passes validation; refuse if every
		// resolved address is blocked.
		var lastErr error
		for _, ip := range ips {
			if cerr := CheckIP(ip, allowPrivate); cerr != nil {
				lastErr = cerr
				continue
			}
			conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr != nil {
				lastErr = derr
				continue
			}
			return conn, nil
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("netguard: %q resolved to no usable address", host)
		}
		return nil, lastErr
	}
}

// JoinHostPort is a small convenience used by callers building addresses.
func JoinHostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
