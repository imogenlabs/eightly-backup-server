package chunkfmt

import (
	"crypto/ed25519"
	"strconv"
)

const sealedCheckReportDomain = "ebs-sealed-check-report-v1"

// SealedCheckReportInput holds the fields bound into a sealed recovery-check
// report signature, signed in struct order after the domain string.
type SealedCheckReportInput struct {
	Datastore, BackupType, BackupID, BackupTime, ManifestSHA256, Outcome string
	Sample                                                               bool
	FilesChecked, FilesTotal                                             int64
	ClaimedAt                                                            string // RFC 3339, UTC, whole seconds
	KeyUsed                                                              string // "password" or "recovery_key"
}

func sealedCheckReportMessage(in SealedCheckReportInput) []byte {
	return encodeLengthPrefixed(
		[]byte(sealedCheckReportDomain),
		[]byte(in.Datastore),
		[]byte(in.BackupType),
		[]byte(in.BackupID),
		[]byte(in.BackupTime),
		[]byte(in.ManifestSHA256),
		[]byte(in.Outcome),
		[]byte(strconv.FormatBool(in.Sample)),
		[]byte(strconv.FormatInt(in.FilesChecked, 10)),
		[]byte(strconv.FormatInt(in.FilesTotal, 10)),
		[]byte(in.ClaimedAt),
		[]byte(in.KeyUsed),
	)
}

// SignSealedCheckReport signs a sealed recovery-check report using the Ed25519
// check key pair derived from k.
func SignSealedCheckReport(k SealKey, in SealedCheckReportInput) []byte {
	_, priv := k.CheckKeyPair()
	return ed25519.Sign(priv, sealedCheckReportMessage(in))
}

// VerifySealedCheckReport verifies a sealed recovery-check report signature
// against the backup header's Ed25519 check_public_key.
func VerifySealedCheckReport(pub ed25519.PublicKey, in SealedCheckReportInput, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, sealedCheckReportMessage(in), sig)
}
