package chunkfmt

import (
	"errors"
	"testing"
	"time"
)

func signedManifest(t *testing.T, hmacKey [32]byte) *Manifest {
	t.Helper()
	m := &Manifest{
		BackupType: "vm",
		BackupID:   "100",
		BackupTime: time.Date(2026, 6, 18, 0, 0, 0, 0, time.UTC),
		Files:      []ManifestFile{{Filename: "disk.img.fidx", Size: 1024, CSum: "abc"}},
		ChunkCount: 3,
		Encrypted:  true,
	}
	if err := SignManifestStruct(m, hmacKey); err != nil {
		t.Fatalf("SignManifestStruct: %v", err)
	}
	return m
}

// EBS-126 (RR-06): the read-time policy enforced by EnforceManifestSignature.
//   - signed + valid  → accepted in both modes
//   - signed + tampered → rejected in both modes (pre-existing SA-006 behavior)
//   - unsigned        → accepted when strict OFF, REJECTED when strict ON
func TestEnforceManifestSignature(t *testing.T) {
	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	hmacKey := mk.HMACKey()

	t.Run("signed valid accepted in both modes", func(t *testing.T) {
		m := signedManifest(t, hmacKey)
		if err := EnforceManifestSignature(m, hmacKey, false); err != nil {
			t.Errorf("lenient mode rejected a valid signed manifest: %v", err)
		}
		if err := EnforceManifestSignature(m, hmacKey, true); err != nil {
			t.Errorf("strict mode rejected a valid signed manifest: %v", err)
		}
	})

	t.Run("signed tampered rejected in both modes", func(t *testing.T) {
		m := signedManifest(t, hmacKey)
		m.Files = []ManifestFile{{Filename: "disk.img.fidx", Size: 1024, CSum: "EVIL"}}
		if err := EnforceManifestSignature(m, hmacKey, false); err == nil {
			t.Error("lenient mode accepted a tampered signed manifest")
		}
		if err := EnforceManifestSignature(m, hmacKey, true); err == nil {
			t.Error("strict mode accepted a tampered signed manifest")
		}
	})

	// The headline EBS-126 case: an UNSIGNED manifest (legacy, or one whose
	// signature was stripped by an attacker).
	t.Run("unsigned accepted when strict off, rejected when strict on", func(t *testing.T) {
		m := &Manifest{BackupType: "ct", BackupID: "200", ChunkCount: 1} // no Signature

		// SABOTAGE direction A — strict OFF accepts the unsigned manifest (backward
		// compatibility must hold).
		if err := EnforceManifestSignature(m, hmacKey, false); err != nil {
			t.Errorf("strict OFF should accept an unsigned legacy manifest, got: %v", err)
		}

		// SABOTAGE direction B — strict ON rejects it with the distinct sentinel.
		err := EnforceManifestSignature(m, hmacKey, true)
		if err == nil {
			t.Fatal("strict ON accepted an unsigned manifest — RR-06 gap not closed")
		}
		if !errors.Is(err, ErrManifestUnsigned) {
			t.Errorf("want ErrManifestUnsigned, got %v", err)
		}
	})
}

func TestRequireSignedManifestsFlag(t *testing.T) {
	orig := RequireSignedManifests()
	t.Cleanup(func() { SetRequireSignedManifests(orig) })

	SetRequireSignedManifests(true)
	if !RequireSignedManifests() {
		t.Error("flag did not set to true")
	}
	SetRequireSignedManifests(false)
	if RequireSignedManifests() {
		t.Error("flag did not set to false")
	}
}
