package checks

import (
	"net/http"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// From the release review: an agent backs up its own machine as a host backup,
// so it may report only for host backups, never for a VM or container group
// that happens to carry the same name.
func TestReportCheck_AgentReportsOnlyForHostBackups(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("vm", "box1", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	body := map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"files_checked":   1,
		"files_total":     1,
		"outcome":         "all_came_back",
		"key_used":        "recovery_key",
	}
	if w := env.post("/api/checks/mystore/vm/box1/2026-04-01T12:00:00Z", body, env.owner, "agent-box1"); w.Code != http.StatusForbidden {
		t.Fatalf("agent report for a vm backup: status = %d, want 403: %s", w.Code, w.Body.String())
	}
}
