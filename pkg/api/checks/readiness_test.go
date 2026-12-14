package checks

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func TestGetReadiness_OwnershipAndAnswers(t *testing.T) {
	env := newChecksEnv(t)
	now := time.Now().UTC()
	env.handler.now = func() time.Time { return now }

	ts := "2026-04-14T12:00:00Z"
	hash := env.makeSnapshot("host", "laptop", ts, chunkfmt.PathFormatEscaped)

	if err := bkp.RecordCheck(env.dir, bkp.CheckRecord{
		Datastore:      env.store,
		BackupType:     "host",
		BackupID:       "laptop",
		BackupTime:     ts,
		ManifestSHA256: hash,
		Kind:           bkp.CheckKindRecovery,
		Reporter:       "server",
		FilesChecked:   4,
		FilesTotal:     4,
		BytesChecked:   4096,
		DurationMS:     1000,
		Outcome:        bkp.CheckOutcomeAllCameBack,
	}); err != nil {
		t.Fatalf("RecordCheck: %v", err)
	}

	// Owner can read readiness and gets yes.
	rec := env.get("/api/readiness/mystore", env.owner, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("owner GET readiness = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var resp struct {
		Success bool                `json:"success"`
		Data    bkp.ReadinessReport `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Success || resp.Data.Datastore != "mystore" || resp.Data.Answer != bkp.ReadinessAnswerYes {
		t.Fatalf("unexpected readiness report: %+v", resp.Data)
	}
	if len(resp.Data.Machines) != 1 || !resp.Data.Machines[0].Green {
		t.Fatalf("unexpected machines: %+v", resp.Data.Machines)
	}

	// Admin can read readiness.
	rec = env.get("/api/readiness/mystore", env.admin, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET readiness = %d, want 200", rec.Code)
	}

	// Non-owner gets 404 (never 403), identical to unknown datastore.
	recOther := env.get("/api/readiness/mystore", env.other, "")
	recUnknown := env.get("/api/readiness/doesnotexist", env.owner, "")
	if recOther.Code != http.StatusNotFound {
		t.Fatalf("non-owner GET readiness = %d, want 404", recOther.Code)
	}
	if recUnknown.Code != http.StatusNotFound {
		t.Fatalf("unknown GET readiness = %d, want 404", recUnknown.Code)
	}
	if recOther.Body.String() != recUnknown.Body.String() {
		t.Fatalf("non-owner body %q differs from unknown body %q", recOther.Body.String(), recUnknown.Body.String())
	}

	// Non-GET is refused with 405.
	recPost := env.post("/api/readiness/mystore", "{}", env.admin, "")
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST readiness = %d, want 405", recPost.Code)
	}

	// Extra path segments are rejected with 400.
	recBad := env.get("/api/readiness/mystore/extra", env.admin, "")
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("extra segment GET readiness = %d, want 400", recBad.Code)
	}
}
