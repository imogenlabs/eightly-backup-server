package chunkfmt

import (
	"testing"
	"time"
)

// EBS-77 (SA-006): a manifest signed with the HMAC subkey verifies, a tampered
// manifest is rejected, and the HMAC key is independent of the encryption key.
func TestManifestHMAC_SignVerifyAndTamper(t *testing.T) {
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	hmacKey := mk.HMACKey()

	m := &Manifest{
		BackupType: "vm",
		BackupID:   "100",
		BackupTime: time.Date(2026, 6, 17, 0, 0, 0, 0, time.UTC),
		Files: []ManifestFile{
			{Filename: "disk.img.fidx", Size: 1024, CSum: "abc"},
		},
		ChunkCount: 3,
		Encrypted:  true,
	}
	if err := SignManifestStruct(m, hmacKey); err != nil {
		t.Fatalf("SignManifestStruct: %v", err)
	}
	if m.Signature == "" {
		t.Fatal("expected a signature")
	}

	// Valid manifest verifies.
	if err := VerifyManifestSignature(m, hmacKey); err != nil {
		t.Fatalf("valid manifest failed verification: %v", err)
	}

	// Tamper: re-point a file to attacker-controlled chunks. Must be rejected.
	tampered := *m
	tampered.Files = []ManifestFile{{Filename: "disk.img.fidx", Size: 1024, CSum: "EVIL"}}
	if err := VerifyManifestSignature(&tampered, hmacKey); err == nil {
		t.Fatal("tampered manifest passed verification (SA-006)")
	}

	// Wrong key (e.g. the encryption subkey reused as MAC key) must NOT verify —
	// this is the key-separation guarantee.
	encKey := mk.EncryptionKey()
	if err := VerifyManifestSignature(m, encKey); err == nil {
		t.Fatal("manifest verified under the encryption key — keys are not separated (SA-006)")
	}
}

// The signature must not depend on JSON field ordering / indentation: a manifest
// round-tripped through Write/Read still verifies.
func TestManifestHMAC_SurvivesSerialization(t *testing.T) {
	mk, _ := GenerateMasterKey()
	hmacKey := mk.HMACKey()

	dir := t.TempDir()
	m := &Manifest{BackupType: "ct", BackupID: "200", Encrypted: true, ChunkCount: 1}
	if err := SignManifestStruct(m, hmacKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := WriteManifest(dir, m); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := ReadManifest(dir)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := VerifyManifestSignature(got, hmacKey); err != nil {
		t.Fatalf("round-tripped manifest failed verification: %v", err)
	}
}
