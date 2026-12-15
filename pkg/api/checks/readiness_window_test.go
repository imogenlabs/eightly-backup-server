package checks

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
)

func TestGetReadiness_MonthlyScheduleWindow(t *testing.T) {
	env := newChecksEnv(t)
	cfg := ds.TestConfig(env.store, env.dir)
	cfg.Owner = env.owner.ID
	cfg.RecoveryCheck = "monthly"
	env.handler.stores = ds.NewTestManager(cfg)

	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	env.handler.now = func() time.Time { return now }

	ts := "2026-03-20T12:00:00Z"
	hash := env.makeSnapshot("host", "laptop", ts, chunkfmt.PathFormatEscaped)

	if err := bkp.RecordCheck(env.dir, bkp.CheckRecord{
		Datastore:      env.store,
		BackupType:     "host",
		BackupID:       "laptop",
		BackupTime:     ts,
		ManifestSHA256: hash,
		Kind:           bkp.CheckKindRecovery,
		Reporter:       "server",
		ReceivedAt:     now.Add(-20 * 24 * time.Hour),
		FilesChecked:   4,
		FilesTotal:     4,
		BytesChecked:   4096,
		DurationMS:     1000,
		Outcome:        bkp.CheckOutcomeAllCameBack,
	}); err != nil {
		t.Fatalf("RecordCheck: %v", err)
	}

	rec := env.get("/api/readiness/mystore", env.owner, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET readiness = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var resp struct {
		Success bool                `json:"success"`
		Data    bkp.ReadinessReport `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Success {
		t.Fatalf("expected success=true")
	}
	if resp.Data.Answer != bkp.ReadinessAnswerYes {
		t.Fatalf("Answer = %q, want %q (line=%q)", resp.Data.Answer, bkp.ReadinessAnswerYes, resp.Data.Line)
	}
	wantLine := "Yes: every machine's backups came back in a test in the last 31 days"
	if resp.Data.Line != wantLine {
		t.Fatalf("Line = %q, want %q", resp.Data.Line, wantLine)
	}
	if len(resp.Data.Machines) != 1 || !resp.Data.Machines[0].Green || resp.Data.Machines[0].State != bkp.MachineStateReady {
		t.Fatalf("unexpected machines: %+v", resp.Data.Machines)
	}

	// Switching the same datastore to daily (7-day window) marks the 20-day-old check stale.
	cfg.RecoveryCheck = "daily"
	env.handler.stores = ds.NewTestManager(cfg)

	recDaily := env.get("/api/readiness/mystore", env.owner, "")
	if recDaily.Code != http.StatusOK {
		t.Fatalf("daily GET readiness = %d %s, want 200", recDaily.Code, recDaily.Body.String())
	}
	var respDaily struct {
		Success bool                `json:"success"`
		Data    bkp.ReadinessReport `json:"data"`
	}
	if err := json.Unmarshal(recDaily.Body.Bytes(), &respDaily); err != nil {
		t.Fatalf("decode daily response: %v", err)
	}
	if respDaily.Data.Answer != bkp.ReadinessAnswerNo {
		t.Fatalf("daily Answer = %q, want %q", respDaily.Data.Answer, bkp.ReadinessAnswerNo)
	}
	wantStale := "laptop: no test restore in the last 7 days"
	if respDaily.Data.Line != wantStale || respDaily.Data.Machines[0].State != bkp.MachineStateStale {
		t.Fatalf("daily got line=%q state=%q, want stale %q", respDaily.Data.Line, respDaily.Data.Machines[0].State, wantStale)
	}
}
