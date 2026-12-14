package checks

import (
	"encoding/base64"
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

// From the second release review: "key used" is not taken on the agent's word.
// Only a report carrying a proof made with the datastore's recovery key is
// recorded as made with the key.
func TestReportCheck_KeyUsedNeedsAProofMadeWithTheKey(t *testing.T) {
	env := newChecksEnv(t)
	mk, err := chunkfmt.LoadOrCreateMasterKey(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	const bTime = "2026-04-01T12:00:00Z"
	hash := env.makeSnapshot("host", "box1", bTime, chunkfmt.PathFormatEscaped)
	report := func(proof []byte) map[string]any {
		b := map[string]any{
			"manifest_sha256": hash, "kind": "recovery", "files_checked": 1, "files_total": 1,
			"outcome": "all_came_back", "key_used": "recovery_key",
		}
		if proof != nil {
			b["key_proof"] = base64.StdEncoding.EncodeToString(proof)
		}
		return b
	}
	path := "/api/checks/mystore/host/box1/" + bTime
	lastKeyUsed := func() string {
		recs := decodeCheckList(t, env.get("/api/checks/mystore", env.owner, "").Body)
		if len(recs) == 0 {
			t.Fatal("no record stored")
		}
		return recs[0].KeyUsed
	}

	// A claim with no proof, or with a proof made with another key, is stored as keyless.
	wrong := make([]byte, 32)
	for _, proof := range [][]byte{nil, chunkfmt.CheckReportProof(wrong, "mystore", "host", "box1", bTime, hash, "all_came_back")} {
		if w := env.post(path, report(proof), env.owner, "agent-box1"); w.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", w.Code, w.Body.String())
		}
		if got := lastKeyUsed(); got != "" {
			t.Fatalf("an unproven key claim was stored as %q", got)
		}
	}

	// A proof made with the datastore's key, for this backup and outcome, counts.
	proof := chunkfmt.CheckReportProof(mk[:], "mystore", "host", "box1", bTime, hash, "all_came_back")
	if w := env.post(path, report(proof), env.owner, "agent-box1"); w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if got := lastKeyUsed(); got != "recovery_key" {
		t.Fatalf("a proven report was stored with key_used %q", got)
	}
}
