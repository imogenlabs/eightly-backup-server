package chunkfmt

import (
	"crypto/hmac"
	"crypto/sha256"
	"strconv"
)

// CheckReportProofDomain namespaces the proof an agent sends with a check
// report to show it held the datastore's recovery key.
const CheckReportProofDomain = "ebs-check-report-v2"

// CheckReportProofInput is what a check report proof is bound to: the backup,
// its record, what the check found, and when the agent made the report.
type CheckReportProofInput struct {
	Datastore, BackupType, BackupID, BackupTime string
	ManifestSHA256, Outcome                     string
	Sample                                      bool
	FilesChecked, FilesTotal                    int64
	ClaimedAt                                   string // RFC 3339, UTC, whole seconds
}

// CheckReportProof is the proof that a check report was made with the
// datastore's recovery key:
//
//	HMAC-SHA256(key, "ebs-check-report-v2" || each field, each preceded by 0)
//
// The server, which holds the same key, recomputes it, and accepts it only
// close to its own clock, so a captured report cannot be replayed later.
func CheckReportProof(key []byte, in CheckReportProofInput) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(CheckReportProofDomain))
	for _, part := range []string{
		in.Datastore, in.BackupType, in.BackupID, in.BackupTime, in.ManifestSHA256, in.Outcome,
		strconv.FormatBool(in.Sample), strconv.FormatInt(in.FilesChecked, 10), strconv.FormatInt(in.FilesTotal, 10),
		in.ClaimedAt,
	} {
		mac.Write([]byte{0})
		mac.Write([]byte(part))
	}
	return mac.Sum(nil)
}
