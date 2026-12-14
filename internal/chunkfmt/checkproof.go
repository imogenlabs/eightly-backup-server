package chunkfmt

import (
	"crypto/hmac"
	"crypto/sha256"
)

// CheckReportProofDomain namespaces the proof an agent sends with a check
// report to show it held the datastore's recovery key.
const CheckReportProofDomain = "ebs-check-report-v1"

// CheckReportProof is the proof that a check report was made with the
// datastore's recovery key, bound to the backup, its record and the outcome:
//
//	HMAC-SHA256(key, "ebs-check-report-v1" || datastore || 0 || type || 0 || id || 0 || time || 0 || manifest SHA-256 || 0 || outcome)
//
// The server, which holds the same key, recomputes it; a report cannot claim
// the key without it.
func CheckReportProof(key []byte, datastore, backupType, backupID, backupTime, manifestSHA256, outcome string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(CheckReportProofDomain))
	for _, part := range []string{datastore, backupType, backupID, backupTime, manifestSHA256, outcome} {
		mac.Write([]byte{0})
		mac.Write([]byte(part))
	}
	return mac.Sum(nil)
}
