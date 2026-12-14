package checks

import (
	"net/http"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// From CodeRabbit's and the council's reviews: a machine whose name is
// "server" reports like any other agent, but its records never carry the
// server's own mark, so they get no trust meant for the server's checks.
func TestReportCheck_AgentNamedServerIsNotTheServer(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("host", "server", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	body := map[string]any{
		"manifest_sha256": hash, "kind": "recovery", "files_checked": 1, "files_total": 1,
		"outcome": "all_came_back",
	}
	for _, tok := range []string{"agent-server", "agent-server-20261214000000"} {
		if w := env.post("/api/checks/mystore/host/server/2026-04-01T12:00:00Z", body, env.owner, tok); w.Code != http.StatusOK {
			t.Fatalf("token %s: status = %d, want 200: %s", tok, w.Code, w.Body.String())
		}
	}
	recs := decodeCheckList(t, env.get("/api/checks/mystore", env.owner, "").Body)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	for _, r := range recs {
		if r.Reporter == "server" {
			t.Fatalf("an agent's report carries the server's own mark: %+v", r)
		}
	}
}
