package checks

import (
	"encoding/base64"
	"net/http"
	"testing"
	"time"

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

// From the second and third release reviews: "key used" is not taken on the
// agent's word. Only a report carrying a fresh proof made with the datastore's
// recovery key is recorded as made with the key, and an old proof cannot be
// replayed.
func TestReportCheck_KeyUsedNeedsAProofMadeWithTheKey(t *testing.T) {
	env := newChecksEnv(t)
	mk, err := chunkfmt.LoadOrCreateMasterKey(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	const bTime = "2026-04-01T12:00:00Z"
	hash := env.makeSnapshot("host", "box1", bTime, chunkfmt.PathFormatEscaped)
	report := func(key []byte, claimed time.Time) map[string]any {
		at := claimed.UTC().Truncate(time.Second)
		b := map[string]any{
			"manifest_sha256": hash, "kind": "recovery", "files_checked": 1, "files_total": 1,
			"outcome": "all_came_back", "key_used": "recovery_key", "claimed_at": at,
		}
		if key != nil {
			proof := chunkfmt.CheckReportProof(key, chunkfmt.CheckReportProofInput{
				Datastore: "mystore", BackupType: "host", BackupID: "box1", BackupTime: bTime,
				ManifestSHA256: hash, Outcome: "all_came_back", FilesChecked: 1, FilesTotal: 1,
				ClaimedAt: at.Format(time.RFC3339),
			})
			b["key_proof"] = base64.StdEncoding.EncodeToString(proof)
		}
		return b
	}
	path := "/api/checks/mystore/host/box1/" + bTime
	keyUsedAfter := func(body map[string]any) string {
		if w := env.post(path, body, env.owner, "agent-box1"); w.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", w.Code, w.Body.String())
		}
		recs := decodeCheckList(t, env.get("/api/checks/mystore", env.owner, "").Body)
		if len(recs) == 0 {
			t.Fatal("no record stored")
		}
		return recs[0].KeyUsed
	}
	now := time.Now()

	if got := keyUsedAfter(report(nil, now)); got != "" {
		t.Fatalf("a claim with no proof was stored as %q", got)
	}
	if got := keyUsedAfter(report(make([]byte, 32), now)); got != "" {
		t.Fatalf("a proof made with another key was stored as %q", got)
	}
	if got := keyUsedAfter(report(mk[:], now.Add(-time.Hour))); got != "" {
		t.Fatalf("an hour-old proof was accepted as %q", got)
	}
	tampered := report(mk[:], now)
	tampered["sample"] = true
	if got := keyUsedAfter(tampered); got != "" {
		t.Fatalf("a proof for a different report was accepted as %q", got)
	}
	if got := keyUsedAfter(report(mk[:], now)); got != "recovery_key" {
		t.Fatalf("a fresh proof made with the key was stored as %q", got)
	}
}
