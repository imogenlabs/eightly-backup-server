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
		if recs := decodeCheckList(t, env.get("/api/checks/mystore", env.owner, "").Body); len(recs) != 0 {
			t.Fatalf("token %s: a refused report was saved: %+v", tok, recs)
		}
	}
	// The normal case still works: another agent name reports for its own machine.
	h2 := env.makeSnapshot("host", "box1", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	body["manifest_sha256"] = h2
	if w := env.post("/api/checks/mystore/host/box1/2026-04-01T12:00:00Z", body, env.owner, "agent-box1"); w.Code != http.StatusOK {
		t.Fatalf("a normal agent report was refused: %d %s", w.Code, w.Body.String())
	}
}
