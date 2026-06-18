package agent

// Enroll exchanges an enrollment token (cfg.Token) for a per-agent API token.
// cfg.BackupID names the agent (defaults to hostname). cfg.Fingerprint pins the
// server's TLS cert (TOFU when empty).
func Enroll(cfg Config) (string, error) {
	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	c := newClient(cfg.Host, cfg.Port, "", cfg.Fingerprint, cfg.AllowPrivate)
	return c.enroll(cfg.Token, id)
}
