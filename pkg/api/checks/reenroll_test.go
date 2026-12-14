package checks

import (
	"net/http"
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A machine that enrolls a second time (a reinstall, a lost token file) gets
// a token named agent-<name>-<YYYYMMDDhhmmss>, because agent-<name> is taken.
// It is still that machine, and its reports are its own.
func TestReportCheck_ReEnrolledAgentReportsForItsOwnMachine(t *testing.T) {
	env := newChecksEnv(t)
	hash := env.makeSnapshot("host", "box1", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)
	body := map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"files_checked":   3,
		"files_total":     3,
		"outcome":         "all_came_back",
	}

	w := env.post("/api/checks/mystore/host/box1/2026-04-01T12:00:00Z", body, env.owner, "agent-box1-20261214000000")
	if w.Code != http.StatusOK {
		t.Fatalf("re-enrolled agent: status = %d, want 200: %s", w.Code, w.Body.String())
	}
	records := decodeCheckList(t, env.get("/api/checks/mystore", env.owner, "").Body)
	if len(records) != 1 || records[0].Reporter != "box1" {
		t.Fatalf("records = %+v, want one reported by box1", records)
	}

	// Only the enrollment's own time suffix is allowed: anything else is
	// another name, and another machine.
	for _, tok := range []string{"agent-box1-2026", "agent-box1-x0261214000000", "agent-box1-20261214000000-1"} {
		if w := env.post("/api/checks/mystore/host/box1/2026-04-01T12:00:00Z", body, env.owner, tok); w.Code != http.StatusForbidden {
			t.Fatalf("token %q: status = %d, want 403", tok, w.Code)
		}
	}
}
