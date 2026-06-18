package config

import "github.com/imogenlabs/eightly-backup-server/internal/netguard"

// validate enforces the SSRF egress guard on a remote's host so a saved remote
// can't be used to reach loopback/RFC1918/link-local services (incl. cloud
// metadata) unless the operator explicitly opts in with AllowPrivate.
func (r Remote) validate() error {
	if r.Host == "" {
		return nil // host is set elsewhere / nothing to check
	}
	return netguard.ValidateHost(r.Host, r.AllowPrivate)
}

// validate guards the S3 endpoint host against SSRF on save.
func (t S3Target) validate() error {
	if t.Endpoint == "" {
		return nil
	}
	return netguard.ValidateEndpoint(t.Endpoint, t.AllowPrivate)
}

// validate guards a notification target's endpoint against SSRF on save.
// Webhook/Gotify endpoints are URLs; SMTP endpoints are smtp:// URLs — both
// carry their host in the URL, so ValidateURL covers all types.
func (n Notification) validate() error {
	if n.Endpoint == "" {
		return nil
	}
	return netguard.ValidateURL(n.Endpoint, n.AllowPrivate)
}
