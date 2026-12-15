package checks

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/agents"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

const (
	maxCheckBodyBytes = 64 * 1024
	agentTokenPrefix  = "agent-"
)

type Handler struct {
	stores  *ds.Manager
	limiter *reportLimiter
	now     func() time.Time
}

func NewHandler(stores *ds.Manager) *Handler {
	return &Handler{
		stores:  stores,
		limiter: newReportLimiter(),
		now:     time.Now,
	}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/checks/", h.handleRouter)
	mux.HandleFunc("/api/readiness/", h.handleReadinessRouter)
}

func (h *Handler) handleRouter(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/checks/")
	parts := strings.Split(rest, "/")

	switch r.Method {
	case http.MethodGet:
		if len(parts) == 1 && parts[0] != "" {
			h.handleList(w, r, parts[0])
			return
		}
		if len(parts) == 4 {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid checks path")
	case http.MethodPost:
		if len(parts) == 4 && parts[0] != "" && parts[1] != "" && parts[2] != "" && parts[3] != "" {
			h.handleReport(w, r, parts[0], parts[1], parts[2], parts[3])
			return
		}
		if len(parts) == 1 && parts[0] != "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeErr(w, http.StatusBadRequest, "path must be /api/checks/{datastore}/{type}/{id}/{time}")
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request, storeName string) {
	cfg := h.authorizedStore(w, r, storeName)
	if cfg == nil {
		return
	}
	records, err := bkp.ListAllChecks(cfg.Path)
	if err != nil {
		log.Printf("[checks] list checks for %s failed: %v", storeName, err)
		writeErr(w, http.StatusInternalServerError, "could not read check records")
		return
	}
	writeOK(w, records)
}

// reportRequest is the JSON body accepted from an agent on POST /api/checks/...
// Fields that are server-authoritative (reporter, received_at, datastore,
// backup_type, backup_id, backup_time) are intentionally absent so the body can
// never override them.
type reportRequest struct {
	ManifestSHA256 string           `json:"manifest_sha256"`
	Kind           bkp.CheckKind    `json:"kind"`
	ClaimedAt      *time.Time       `json:"claimed_at,omitempty"`
	FilesChecked   int64            `json:"files_checked"`
	FilesTotal     int64            `json:"files_total"`
	Sample         bool             `json:"sample"`
	BytesChecked   int64            `json:"bytes_checked"`
	DurationMS     int64            `json:"duration_ms"`
	Outcome        bkp.CheckOutcome `json:"outcome"`
	FailedPaths    []string         `json:"failed_paths,omitempty"`
	FailedCount    int64            `json:"failed_count"`
	LeftOffCount   int64            `json:"left_off_count"`
	Summary        string           `json:"summary,omitempty"`
	KeyUsed        string           `json:"key_used,omitempty"`
	// KeyProof is chunkfmt.CheckReportProof made with the recovery key. Only a
	// report whose proof checks out is recorded as made with the key.
	KeyProof string `json:"key_proof,omitempty"`
	// SealProof is base64(chunkfmt.SignSealedCheckReport) for a sealed backup
	// (path_format 3 or 4), verified against check_public_key in seal.blob.
	SealProof string `json:"seal_proof,omitempty"`
}

func (h *Handler) handleReport(w http.ResponseWriter, r *http.Request, storeName, backupType, backupID, backupTime string) {
	uid, _ := callerIdentity(r)

	// Only an enrolled agent API token ("agent-<name>") may report checks.
	// Browser sessions (empty token name) and non-agent tokens are refused.
	tokenName := auth.CurrentTokenName(r)
	if !strings.HasPrefix(tokenName, agentTokenPrefix) || len(tokenName) <= len(agentTokenPrefix) {
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "check report requires an enrolled agent API token")
		writeErr(w, http.StatusForbidden, "only an enrolled agent token may report checks")
		return
	}
	agentName := agentNameFromToken(tokenName)
	// Rate limit: at most 30 reports per agent token per hour.
	if retry, ok := h.limiter.allow(tokenName); !ok {
		auth.LogSecurityEvent(r, "checks.rate_limited", uid, "agent token "+tokenName+" exceeded check report rate limit")
		w.Header().Set("Retry-After", retry)
		writeErr(w, http.StatusTooManyRequests, "too many check reports; try again later")
		return
	}

	// Enforce datastore existence and ownership (404 for unknown or unowned).
	cfg := h.authorizedStore(w, r, storeName)
	if cfg == nil {
		return
	}

	if !validSegment(backupType) || !validSegment(backupID) || !validSegment(backupTime) {
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "invalid backup path segment")
		writeErr(w, http.StatusBadRequest, "invalid path segment")
		return
	}

	// An agent may report only for its own machine, which it backs up as a
	// host backup.
	if backupType != "host" || agents.SanitizeAgentName(backupID) != agentName {
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "agent "+agentName+" attempted to report for backup "+backupID)
		writeErr(w, http.StatusForbidden, "agent may only report checks for its own machine")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCheckBodyBytes)
	var req reportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			auth.LogSecurityEvent(r, "checks.report_refused", uid, "check report body exceeds size limit")
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "invalid JSON check report")
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	// Agents may only report recovery checks.
	if req.Kind == bkp.CheckKindStorage {
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "agent attempted to report storage check")
		writeErr(w, http.StatusForbidden, "agents may only report recovery checks")
		return
	}
	if req.Kind != bkp.CheckKindRecovery {
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "unknown check kind")
		writeErr(w, http.StatusBadRequest, "invalid check kind: must be recovery")
		return
	}

	failedPaths := req.FailedPaths
	if len(failedPaths) > bkp.MaxFailedPaths {
		failedPaths = failedPaths[:bkp.MaxFailedPaths]
	}

	snapDir := filepath.Join(cfg.Path, backupType, backupID, backupTime)
	mfFile, err := os.Open(filepath.Join(snapDir, "index.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			auth.LogSecurityEvent(r, "checks.report_refused", uid, "backup not found")
			writeErr(w, http.StatusNotFound, "backup not found")
			return
		}
		log.Printf("[checks] read manifest for %s/%s/%s/%s failed: %v", storeName, backupType, backupID, backupTime, err)
		writeErr(w, http.StatusInternalServerError, "could not record check")
		return
	}
	defer mfFile.Close()
	mh := sha256.New()
	if _, err := io.Copy(mh, mfFile); err != nil {
		log.Printf("[checks] hash manifest for %s/%s/%s/%s failed: %v", storeName, backupType, backupID, backupTime, err)
		writeErr(w, http.StatusInternalServerError, "could not record check")
		return
	}
	actualHash := hex.EncodeToString(mh.Sum(nil))
	if strings.ToLower(strings.TrimSpace(req.ManifestSHA256)) != actualHash {
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "manifest hash mismatch")
		writeErr(w, http.StatusConflict, "manifest hash does not match the backup on disk")
		return
	}
	if _, err := mfFile.Seek(0, io.SeekStart); err != nil {
		log.Printf("[checks] rewind manifest for %s/%s/%s/%s failed: %v", storeName, backupType, backupID, backupTime, err)
		writeErr(w, http.StatusInternalServerError, "could not record check")
		return
	}
	var hdrEntry *chunkfmt.ManifestFile
	manifest, _, err := chunkfmt.StreamManifestReader(mfFile, func(mf chunkfmt.ManifestFile) error {
		if mf.Filename == chunkfmt.SealHeaderFile && hdrEntry == nil {
			cp := mf
			hdrEntry = &cp
		}
		return nil
	})
	if err != nil {
		auth.LogSecurityEvent(r, "checks.report_refused", uid, "backup manifest cannot be parsed")
		writeErr(w, http.StatusBadRequest, "invalid check report: backup manifest cannot be parsed")
		return
	}
	sealed := chunkfmt.IsSealedPathFormat(manifest.PathFormat)

	summary := req.Summary
	var keyUsed string
	if sealed {
		summary = sealedCheckSummary(req.Outcome, req.Sample, req.FilesChecked, req.FilesTotal, req.FailedCount)
		keyUsed = h.provenSealedKeyUsed(snapDir, hdrEntry, storeName, backupType, backupID, backupTime, req)
	} else {
		keyUsed = h.provenKeyUsed(cfg.Path, storeName, backupType, backupID, backupTime, req)
	}

	rec := bkp.CheckRecord{
		Datastore:      storeName,
		BackupType:     backupType,
		BackupID:       backupID,
		BackupTime:     backupTime,
		ManifestSHA256: req.ManifestSHA256,
		Kind:           req.Kind,
		Reporter:       agentReporter(agentName),
		ClaimedAt:      req.ClaimedAt,
		FilesChecked:   req.FilesChecked,
		FilesTotal:     req.FilesTotal,
		Sample:         req.Sample,
		BytesChecked:   req.BytesChecked,
		DurationMS:     req.DurationMS,
		Outcome:        req.Outcome,
		FailedPaths:    failedPaths,
		FailedCount:    req.FailedCount,
		LeftOffCount:   req.LeftOffCount,
		Summary:        summary,
		KeyUsed:        keyUsed,
	}
	if req.KeyUsed != "" && rec.KeyUsed == "" {
		auth.LogSecurityEvent(r, "checks.key_claim_unproven", uid, "agent "+agentName+" claimed key_used "+req.KeyUsed+" without a valid proof; recorded as made without a key")
	}

	if err := bkp.RecordCheck(cfg.Path, rec); err != nil {
		switch {
		case errors.Is(err, bkp.ErrManifestMismatch):
			auth.LogSecurityEvent(r, "checks.report_refused", uid, "manifest hash mismatch")
			writeErr(w, http.StatusConflict, "manifest hash does not match the backup on disk")
		case errors.Is(err, bkp.ErrBackupNotFound):
			auth.LogSecurityEvent(r, "checks.report_refused", uid, "backup not found")
			writeErr(w, http.StatusNotFound, "backup not found")
		case errors.Is(err, bkp.ErrInvalidCheck):
			auth.LogSecurityEvent(r, "checks.report_refused", uid, err.Error())
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			log.Printf("[checks] record check for %s/%s/%s/%s failed: %v", storeName, backupType, backupID, backupTime, err)
			writeErr(w, http.StatusInternalServerError, "could not record check")
		}
		return
	}

	writeOK(w, map[string]bool{"recorded": true})
}

// authorizedStore looks up a datastore and enforces per-datastore ownership,
// returning 404 for both unknown and unowned datastores (SA-002).
func (h *Handler) authorizedStore(w http.ResponseWriter, r *http.Request, storeName string) *ds.Config {
	uid, isAdmin := callerIdentity(r)
	if storeName == auth.CanaryDatastore {
		auth.LogHoneytokenTrip(r, uid, storeName)
	}
	cfg := h.stores.Get(storeName)
	if cfg == nil {
		writeErr(w, http.StatusNotFound, "datastore not found")
		return nil
	}
	if !cfg.AccessibleBy(uid, isAdmin) {
		auth.LogSecurityEvent(r, "authz.cross_tenant_denied", uid, "non-owner access to datastore "+storeName)
		writeErr(w, http.StatusNotFound, "datastore not found")
		return nil
	}
	return cfg
}

func callerIdentity(r *http.Request) (userID string, isAdmin bool) {
	u := auth.CurrentUser(r)
	if u == nil {
		return "", false
	}
	return u.ID, u.Role == "admin"
}

// agentNameFromToken returns the machine name an enrolled agent's token was
// issued for. A machine that enrolls again while agent-<name> exists is given
// agent-<name>-<YYYYMMDDhhmmss> (pkg/api/agents handleEnroll); that suffix is
// the enrollment's time, not part of the name.
func agentNameFromToken(tokenName string) string {
	name := strings.TrimPrefix(tokenName, agentTokenPrefix)
	if i := len(name) - len("-20060102150405"); i > 0 && name[i] == '-' {
		if _, err := time.Parse("20060102150405", name[i+1:]); err == nil {
			return name[:i]
		}
	}
	return name
}

func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '-' || c == '_' || c == '.' || c == ':' || c == '+':
		default:
			return false
		}
	}
	return true
}

func writeOK(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    data,
	})
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   msg,
	})
}

// keyProofClockSkew is how far a report's claimed time may be from the
// server's clock for its key proof to count, so a captured report cannot be
// replayed later to look fresh.
const keyProofClockSkew = 15 * time.Minute

// provenKeyUsed returns "recovery_key" only when the report carries a fresh
// proof made with this datastore's recovery key for exactly this report, and ""
// otherwise. The agent's own key_used field is never taken on its word.
func (h *Handler) provenKeyUsed(storePath, storeName, backupType, backupID, backupTime string, req reportRequest) string {
	if req.KeyProof == "" || req.ClaimedAt == nil {
		return ""
	}
	if d := h.now().Sub(*req.ClaimedAt); d > keyProofClockSkew || d < -keyProofClockSkew {
		return ""
	}
	got, err := base64.StdEncoding.DecodeString(req.KeyProof)
	if err != nil {
		return ""
	}
	mk, err := chunkfmt.LoadMasterKey(storePath)
	if err != nil {
		return ""
	}
	want := chunkfmt.CheckReportProof(mk[:], chunkfmt.CheckReportProofInput{
		Datastore: storeName, BackupType: backupType, BackupID: backupID, BackupTime: backupTime,
		ManifestSHA256: req.ManifestSHA256, Outcome: string(req.Outcome), Sample: req.Sample,
		FilesChecked: req.FilesChecked, FilesTotal: req.FilesTotal,
		ClaimedAt: req.ClaimedAt.UTC().Format(time.RFC3339),
	})
	if !hmac.Equal(got, want) {
		return ""
	}
	return "recovery_key"
}

const maxSealHeaderRead = 64 << 10

// provenSealedKeyUsed verifies a sealed backup check report's Ed25519
// seal_proof against the backup's seal.blob check_public_key within the
// 15-minute window. Only "password" or "recovery_key" is accepted.
func (h *Handler) provenSealedKeyUsed(snapDir string, hdrEntry *chunkfmt.ManifestFile, storeName, backupType, backupID, backupTime string, req reportRequest) string {
	if (req.KeyUsed != "password" && req.KeyUsed != "recovery_key") || req.SealProof == "" || req.ClaimedAt == nil {
		return ""
	}
	if d := h.now().Sub(*req.ClaimedAt); d > keyProofClockSkew || d < -keyProofClockSkew {
		return ""
	}
	sig, err := base64.StdEncoding.DecodeString(req.SealProof)
	if err != nil {
		return ""
	}
	if hdrEntry == nil || hdrEntry.CSum == "" {
		return ""
	}
	hdrPath := filepath.Join(snapDir, chunkfmt.SealHeaderFile)
	lfi, err := os.Lstat(hdrPath)
	if err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return ""
	}
	f, err := os.Open(hdrPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return ""
	}
	hdrBytes, err := io.ReadAll(io.LimitReader(f, maxSealHeaderRead+1))
	if err != nil || len(hdrBytes) > maxSealHeaderRead || int64(len(hdrBytes)) != hdrEntry.Size {
		return ""
	}
	hdrSum := sha256.Sum256(hdrBytes)
	if !strings.EqualFold(hex.EncodeToString(hdrSum[:]), hdrEntry.CSum) {
		return ""
	}
	hdr, err := chunkfmt.ParseSealHeader(hdrBytes)
	if err != nil {
		return ""
	}
	ok := chunkfmt.VerifySealedCheckReport(ed25519.PublicKey(hdr.CheckPublicKey), chunkfmt.SealedCheckReportInput{
		Datastore:      storeName,
		BackupType:     backupType,
		BackupID:       backupID,
		BackupTime:     backupTime,
		ManifestSHA256: req.ManifestSHA256,
		Outcome:        string(req.Outcome),
		Sample:         req.Sample,
		FilesChecked:   req.FilesChecked,
		FilesTotal:     req.FilesTotal,
		ClaimedAt:      req.ClaimedAt.UTC().Format(time.RFC3339),
		KeyUsed:        req.KeyUsed,
	}, sig)
	if !ok {
		return ""
	}
	return req.KeyUsed
}

// sealedCheckSummary builds a server-authored summary for a sealed backup
// check purely from outcome and counts, never storing agent-supplied text.
func sealedCheckSummary(outcome bkp.CheckOutcome, sample bool, filesChecked, filesTotal, failedCount int64) string {
	sampled := sample || (filesTotal > 0 && filesChecked < filesTotal)
	switch outcome {
	case bkp.CheckOutcomeAllCameBack:
		if sampled {
			return fmt.Sprintf("%d of %d file(s) restored and matched (sample)", filesChecked, filesTotal)
		}
		return fmt.Sprintf("all %d file(s) restored and matched", filesChecked)
	case bkp.CheckOutcomeLeftOff:
		if sampled {
			return fmt.Sprintf("%d of %d file(s) restored and matched (sample); some permissions or details were left off", filesChecked, filesTotal)
		}
		return fmt.Sprintf("all %d file(s) restored and matched; some permissions or details were left off", filesChecked)
	case bkp.CheckOutcomeFailed:
		if failedCount > 0 && filesTotal > 0 {
			return fmt.Sprintf("%d of %d file(s) did not match", failedCount, filesTotal)
		}
		return "recovery check failed"
	case bkp.CheckOutcomeCouldNotCheck:
		return "could not check this sealed backup"
	default:
		return ""
	}
}

// agentReporter is the reporter name stored for an agent's check. "server"
// marks the server's own checks, so a machine whose name is "server" is
// stored as "server (agent)" and gets no trust meant for the server.
func agentReporter(agentName string) string {
	if agentName == "server" {
		return "server (agent)"
	}
	return agentName
}
