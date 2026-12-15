package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

func (e *checksEnv) makeSealedSnapshot(bType, bID, bTime string, k chunkfmt.SealKey) string {
	e.t.Helper()
	snapDir := filepath.Join(e.dir, bType, bID, bTime)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		e.t.Fatal(err)
	}
	pub, _ := k.CheckKeyPair()
	hdrBytes, err := json.Marshal(chunkfmt.SealHeader{
		Format:         "ebs-sealed-v1",
		KDF:            "pbkdf2-sha256",
		Iterations:     600_000,
		Salt:           bytes.Repeat([]byte{0x11}, 32),
		ArchiveSalt:    bytes.Repeat([]byte{0x22}, 32),
		CheckPublicKey: pub,
		ArchiveParts:   1,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, chunkfmt.SealHeaderFile), hdrBytes, 0o600); err != nil {
		e.t.Fatal(err)
	}
	hdrSum := sha256.Sum256(hdrBytes)
	m := &chunkfmt.Manifest{
		BackupType: bType,
		BackupID:   bID,
		BackupTime: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		CreatedAt:  time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC),
		PathFormat: chunkfmt.PathFormatSealed,
		Files: []chunkfmt.ManifestFile{{
			Filename: chunkfmt.SealHeaderFile,
			Size:     int64(len(hdrBytes)),
			CSum:     hex.EncodeToString(hdrSum[:]),
		}},
	}
	if err := chunkfmt.WriteManifest(snapDir, m); err != nil {
		e.t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(snapDir, "index.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func makeSealProof(k chunkfmt.SealKey, store, bType, bID, bTime, hash, outcome string, sample bool, checked, total int64, claimedAt time.Time, keyUsed string) string {
	sig := chunkfmt.SignSealedCheckReport(k, chunkfmt.SealedCheckReportInput{
		Datastore:      store,
		BackupType:     bType,
		BackupID:       bID,
		BackupTime:     bTime,
		ManifestSHA256: hash,
		Outcome:        outcome,
		Sample:         sample,
		FilesChecked:   checked,
		FilesTotal:     total,
		ClaimedAt:      claimedAt.UTC().Format(time.RFC3339),
		KeyUsed:        keyUsed,
	})
	return base64.StdEncoding.EncodeToString(sig)
}

func TestSealedCheckReport_ValidProofRecordsKeyUsedAndIgnoresAgentSummary(t *testing.T) {
	for _, keyUsed := range []string{"password", "recovery_key"} {
		t.Run(keyUsed, func(t *testing.T) {
			env := newChecksEnv(t)
			var k chunkfmt.SealKey
			k[0] = 42
			const ts = "2026-04-01T12:00:00Z"
			hash := env.makeSealedSnapshot("host", "vault", ts, k)
			now := time.Now().UTC().Truncate(time.Second)

			proof := makeSealProof(k, env.store, "host", "vault", ts, hash, string(bkp.CheckOutcomeAllCameBack), false, 12, 12, now, keyUsed)
			rec := env.post("/api/checks/mystore/host/vault/"+ts, map[string]any{
				"manifest_sha256": hash,
				"kind":            "recovery",
				"claimed_at":      now,
				"files_checked":   12,
				"files_total":     12,
				"sample":          false,
				"bytes_checked":   4096,
				"duration_ms":     150,
				"outcome":         "all_came_back",
				"summary":         "secret/taxes/2026.pdf looked good",
				"key_used":        keyUsed,
				"seal_proof":      proof,
			}, env.owner, "agent-vault")
			if rec.Code != http.StatusOK {
				t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
			}

			all, err := bkp.ListAllChecks(env.dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(all) != 1 {
				t.Fatalf("records = %d, want 1", len(all))
			}
			got := all[0]
			if got.KeyUsed != keyUsed {
				t.Errorf("KeyUsed = %q, want %q", got.KeyUsed, keyUsed)
			}
			if strings.Contains(got.Summary, "secret") || strings.Contains(got.Summary, "taxes") || strings.Contains(got.Summary, "2026.pdf") {
				t.Errorf("stored summary leaked agent text: %q", got.Summary)
			}
			if got.Summary == "" {
				t.Error("expected server-generated summary, got empty")
			}
		})
	}
}

func TestSealedCheckReport_InvalidProofRecordedWithoutKeyAndLogged(t *testing.T) {
	const ts = "2026-04-01T12:00:00Z"
	var rightKey, wrongKey chunkfmt.SealKey
	rightKey[0] = 1
	wrongKey[0] = 2

	cases := []struct {
		name string
		make func(env *checksEnv, hash string, now time.Time) map[string]any
	}{
		{
			name: "wrong sealing key",
			make: func(env *checksEnv, hash string, now time.Time) map[string]any {
				return map[string]any{
					"manifest_sha256": hash,
					"kind":            "recovery",
					"claimed_at":      now,
					"files_checked":   5,
					"files_total":     5,
					"outcome":         "all_came_back",
					"key_used":        "password",
					"seal_proof":      makeSealProof(wrongKey, env.store, "host", "vault", ts, hash, "all_came_back", false, 5, 5, now, "password"),
				}
			},
		},
		{
			name: "tampered files_checked after signing",
			make: func(env *checksEnv, hash string, now time.Time) map[string]any {
				return map[string]any{
					"manifest_sha256": hash,
					"kind":            "recovery",
					"claimed_at":      now,
					"files_checked":   6,
					"files_total":     6,
					"outcome":         "all_came_back",
					"key_used":        "password",
					"seal_proof":      makeSealProof(rightKey, env.store, "host", "vault", ts, hash, "all_came_back", false, 5, 5, now, "password"),
				}
			},
		},
		{
			name: "tampered key_used after signing",
			make: func(env *checksEnv, hash string, now time.Time) map[string]any {
				return map[string]any{
					"manifest_sha256": hash,
					"kind":            "recovery",
					"claimed_at":      now,
					"files_checked":   5,
					"files_total":     5,
					"outcome":         "all_came_back",
					"key_used":        "recovery_key",
					"seal_proof":      makeSealProof(rightKey, env.store, "host", "vault", ts, hash, "all_came_back", false, 5, 5, now, "password"),
				}
			},
		},
		{
			name: "stale claimed_at past 15-minute window",
			make: func(env *checksEnv, hash string, now time.Time) map[string]any {
				old := now.Add(-16 * time.Minute)
				return map[string]any{
					"manifest_sha256": hash,
					"kind":            "recovery",
					"claimed_at":      old,
					"files_checked":   5,
					"files_total":     5,
					"outcome":         "all_came_back",
					"key_used":        "password",
					"seal_proof":      makeSealProof(rightKey, env.store, "host", "vault", ts, hash, "all_came_back", false, 5, 5, old, "password"),
				}
			},
		},
		{
			name: "datastore key_proof refused on sealed backup",
			make: func(env *checksEnv, hash string, now time.Time) map[string]any {
				mk, err := chunkfmt.LoadOrCreateMasterKey(env.dir)
				if err != nil {
					t.Fatal(err)
				}
				kp := base64.StdEncoding.EncodeToString(chunkfmt.CheckReportProof(mk[:], chunkfmt.CheckReportProofInput{
					Datastore:      env.store,
					BackupType:     "host",
					BackupID:       "vault",
					BackupTime:     ts,
					ManifestSHA256: hash,
					Outcome:        "all_came_back",
					Sample:         false,
					FilesChecked:   5,
					FilesTotal:     5,
					ClaimedAt:      now.UTC().Format(time.RFC3339),
				}))
				return map[string]any{
					"manifest_sha256": hash,
					"kind":            "recovery",
					"claimed_at":      now,
					"files_checked":   5,
					"files_total":     5,
					"outcome":         "all_came_back",
					"key_used":        "recovery_key",
					"key_proof":       kp,
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newChecksEnv(t)
			hash := env.makeSealedSnapshot("host", "vault", ts, rightKey)
			now := time.Now().UTC().Truncate(time.Second)

			var logs bytes.Buffer
			prevOut := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(prevOut)

			rec := env.post("/api/checks/mystore/host/vault/"+ts, tc.make(env, hash, now), env.owner, "agent-vault")
			if rec.Code != http.StatusOK {
				t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
			}

			all, err := bkp.ListAllChecks(env.dir)
			if err != nil {
				t.Fatal(err)
			}
			got := all[0]
			if got.KeyUsed != "" {
				t.Errorf("KeyUsed = %q, want empty", got.KeyUsed)
			}
			if !strings.Contains(logs.String(), "checks.key_claim_unproven") {
				t.Errorf("expected checks.key_claim_unproven security log, got %q", logs.String())
			}
		})
	}
}

func TestSealedCheckReport_SealProofIgnoredOnUnsealedBackup(t *testing.T) {
	env := newChecksEnv(t)
	const ts = "2026-04-01T12:00:00Z"
	hash := env.makeSnapshot("host", "laptop", ts, chunkfmt.PathFormatEscaped)
	var k chunkfmt.SealKey
	k[0] = 7
	now := time.Now().UTC().Truncate(time.Second)

	rec := env.post("/api/checks/mystore/host/laptop/"+ts, map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"claimed_at":      now,
		"files_checked":   3,
		"files_total":     3,
		"outcome":         "all_came_back",
		"key_used":        "password",
		"seal_proof":      makeSealProof(k, env.store, "host", "laptop", ts, hash, "all_came_back", false, 3, 3, now, "password"),
	}, env.owner, "agent-laptop")
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	all, err := bkp.ListAllChecks(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := all[0].KeyUsed; got != "" {
		t.Fatalf("unsealed backup accepted seal_proof: KeyUsed = %q, want empty", got)
	}
}

func TestSealedCheckReport_FailedOutcomeSummaryFromCountsOnly(t *testing.T) {
	env := newChecksEnv(t)
	var k chunkfmt.SealKey
	k[0] = 11
	const ts = "2026-04-01T12:00:00Z"
	hash := env.makeSealedSnapshot("host", "vault", ts, k)
	now := time.Now().UTC().Truncate(time.Second)

	proof := makeSealProof(k, env.store, "host", "vault", ts, hash, "failed", false, 10, 10, now, "password")
	rec := env.post("/api/checks/mystore/host/vault/"+ts, map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"claimed_at":      now,
		"files_checked":   10,
		"files_total":     10,
		"failed_count":    3,
		"outcome":         "failed",
		"summary":         "private/payroll.xlsx failed",
		"key_used":        "password",
		"seal_proof":      proof,
	}, env.owner, "agent-vault")
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	all, err := bkp.ListAllChecks(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	got := all[0]
	if got.KeyUsed != "password" {
		t.Errorf("KeyUsed = %q, want password", got.KeyUsed)
	}
	if strings.Contains(got.Summary, "payroll") || strings.Contains(got.Summary, "private") {
		t.Errorf("summary leaked private path: %q", got.Summary)
	}
	if !strings.Contains(got.Summary, "3") || !strings.Contains(got.Summary, "10") {
		t.Errorf("summary = %q, want counts 3 and 10", got.Summary)
	}
}

func TestSealedCheckReport_SampledPassSummarySaysSample(t *testing.T) {
	env := newChecksEnv(t)
	var k chunkfmt.SealKey
	k[0] = 19
	const ts = "2026-04-01T12:00:00Z"
	hash := env.makeSealedSnapshot("host", "vault", ts, k)
	now := time.Now().UTC().Truncate(time.Second)

	proof := makeSealProof(k, env.store, "host", "vault", ts, hash, "all_came_back", true, 3, 10, now, "password")
	rec := env.post("/api/checks/mystore/host/vault/"+ts, map[string]any{
		"manifest_sha256": hash,
		"kind":            "recovery",
		"claimed_at":      now,
		"files_checked":   3,
		"files_total":     10,
		"sample":          true,
		"outcome":         "all_came_back",
		"key_used":        "password",
		"seal_proof":      proof,
	}, env.owner, "agent-vault")
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	all, err := bkp.ListAllChecks(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	got := all[0]
	want := "3 of 10 file(s) restored and matched (sample)"
	if got.Summary != want {
		t.Fatalf("Summary = %q, want %q", got.Summary, want)
	}
}
