package datastore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Confirming a datastore's recovery key without ever sending the key over the
// wire (EBS-240). Both routes are POST under /api/datastores/, which the policy
// limits to admins.

// handleRecoveryKeyChallenge issues a fresh, single-use 32-byte random
// challenge kept in memory for 5 minutes.
func (h *Handler) handleRecoveryKeyChallenge(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	if _, err := chunkfmt.LoadMasterKey(c.Path); os.IsNotExist(err) {
		writeErr(w, http.StatusNotFound, "this datastore has no key yet: it gets one with its first backup")
		return
	} else if err != nil {
		serverErr(w, http.StatusInternalServerError, "LoadMasterKey", err)
		return
	}

	id, chal, err := h.recoveryChallenges.Issue(c.Name)
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "IssueRecoveryKeyChallenge", err)
		return
	}
	uid, _ := caller(r)
	log.Printf("[SECURITY] datastore.recovery_key_challenge user=%s datastore=%q", uid, c.Name)
	w.Header().Set("Cache-Control", "no-store")
	writeOK(w, map[string]string{
		"id":        id,
		"challenge": base64.StdEncoding.EncodeToString(chal),
	})
}

// handleRecoveryKeyConfirm checks an HMAC-SHA256 proof computed by the browser
// from the owner's recovery key and the issued challenge. The key itself never
// leaves the browser, and neither the key nor the MAC is ever logged.
func (h *Handler) handleRecoveryKeyConfirm(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := h.authorizedGet(w, r, name)
	if c == nil {
		return
	}
	uid, _ := caller(r)

	if retry, ok := h.recoveryConfirmLimiter.Allow(c.Name); !ok {
		log.Printf("[SECURITY] datastore.recovery_key_confirm user=%s datastore=%q result=rate_limited", uid, c.Name)
		w.Header().Set("Retry-After", retry)
		writeErr(w, http.StatusTooManyRequests, "too many recovery key confirmation attempts; try again later")
		return
	}

	var req struct {
		ID  string `json:"id"`
		MAC string `json:"mac"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		log.Printf("[SECURITY] datastore.recovery_key_confirm user=%s datastore=%q result=bad_request", uid, c.Name)
		writeErr(w, http.StatusBadRequest, "send {\"id\": \"...\", \"mac\": \"...\"}")
		return
	}
	if req.ID == "" || req.MAC == "" {
		log.Printf("[SECURITY] datastore.recovery_key_confirm user=%s datastore=%q result=bad_request", uid, c.Name)
		writeErr(w, http.StatusBadRequest, "challenge id and mac are required")
		return
	}
	macBytes, err := base64.StdEncoding.DecodeString(req.MAC)
	if err != nil || len(macBytes) != sha256.Size {
		log.Printf("[SECURITY] datastore.recovery_key_confirm user=%s datastore=%q result=bad_request", uid, c.Name)
		writeErr(w, http.StatusBadRequest, "invalid confirmation proof")
		return
	}

	mk, err := chunkfmt.LoadMasterKey(c.Path)
	if os.IsNotExist(err) {
		writeErr(w, http.StatusNotFound, "this datastore has no key yet: it gets one with its first backup")
		return
	}
	if err != nil {
		serverErr(w, http.StatusInternalServerError, "LoadMasterKey", err)
		return
	}

	challenge, ok := h.recoveryChallenges.Consume(c.Name, req.ID)
	if !ok {
		log.Printf("[SECURITY] datastore.recovery_key_confirm user=%s datastore=%q result=invalid_challenge", uid, c.Name)
		writeErr(w, http.StatusBadRequest, "confirmation challenge expired or already used; try again")
		return
	}

	if !bkp.VerifyRecoveryKeyConfirmMAC(mk, c.Name, challenge, macBytes) {
		log.Printf("[SECURITY] datastore.recovery_key_confirm user=%s datastore=%q result=mismatch", uid, c.Name)
		writeErr(w, http.StatusBadRequest, "this is not the recovery key for this datastore")
		return
	}

	nowFn := h.now
	if nowFn == nil {
		nowFn = time.Now
	}
	confirmedAt := nowFn().UTC()
	if err := bkp.RecordRecoveryKeyConfirmed(c.Path, confirmedAt); err != nil {
		serverErr(w, http.StatusInternalServerError, "RecordRecoveryKeyConfirmed", err)
		return
	}
	log.Printf("[SECURITY] datastore.recovery_key_confirm user=%s datastore=%q result=confirmed", uid, c.Name)
	w.Header().Set("Cache-Control", "no-store")
	writeOK(w, map[string]any{
		"confirmed":    true,
		"confirmed_at": confirmedAt,
	})
}
