package checks

import (
	"net/http"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// From CodeRabbit's release review: an agent enrolled under the name "server"
// must not report, because "server" marks the server's own checks.
func TestReportCheck_AgentNamedServerIsRefused(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("host", "server", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	body := map[string]any{
		"manifest_sha256": hash, "kind": "recovery", "files_checked": 1, "files_total": 1,
		"outcome": "all_came_back",
	}
	for _, tok := range []string{"agent-server", "agent-server-20261214000000"} {
		if w := env.post("/api/checks/mystore/host/server/2026-04-01T12:00:00Z", body, env.owner, tok); w.Code != http.StatusForbidden {
			t.Fatalf("token %s: status = %d, want 403: %s", tok, w.Code, w.Body.String())
		}
	}
}
