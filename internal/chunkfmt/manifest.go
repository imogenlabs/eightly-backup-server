package chunkfmt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type ManifestFile struct {
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	CSum     string `json:"csum"`
}

type Manifest struct {
	BackupType     string         `json:"backup_type"`
	BackupID       string         `json:"backup_id"`
	BackupTime     time.Time      `json:"backup_time"`
	Files          []ManifestFile `json:"files"`
	ChunkCount     int64          `json:"chunk_count"`
	TotalSize      int64          `json:"total_size"`
	CreatedAt      time.Time      `json:"created_at"`
	Signature      string         `json:"signature,omitempty"`
	KeyFingerprint string         `json:"key_fingerprint,omitempty"`
	Encrypted      bool           `json:"encrypted"`
}

func WriteManifest(dir string, m *Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "index.json")
	tmp := p + ".tmp"
	// Manifests may carry key fingerprints and backup layout; restrict to owner
	// (SA-020 / EBS-91).
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	return os.Rename(tmp, p)
}

func ReadManifest(dir string) (*Manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func BuildManifest(snapDir string, backupType, backupID string, backupTime time.Time, chunkCount int64) (*Manifest, error) {
	m := &Manifest{
		BackupType: backupType,
		BackupID:   backupID,
		BackupTime: backupTime,
		CreatedAt:  time.Now().UTC(),
		ChunkCount: chunkCount,
	}

	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "index.json" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(snapDir, e.Name()))
		if err != nil {
			continue
		}
		h := sha256.Sum256(data)
		m.Files = append(m.Files, ManifestFile{
			Filename: e.Name(),
			Size:     info.Size(),
			CSum:     hex.EncodeToString(h[:]),
		})
		m.TotalSize += info.Size()
	}
	return m, nil
}

// SignManifestStruct serializes the manifest without the signature field, computes
// HMAC-SHA256, and sets the Signature and KeyFingerprint fields on the manifest.
func SignManifestStruct(m *Manifest, key [32]byte) error {
	// Clear signature fields before serializing for signing
	saved := m.Signature
	savedFP := m.KeyFingerprint
	m.Signature = ""
	m.KeyFingerprint = ""

	data, err := json.Marshal(m)
	if err != nil {
		m.Signature = saved
		m.KeyFingerprint = savedFP
		return fmt.Errorf("marshal manifest for signing: %w", err)
	}

	m.Signature = SignManifest(key, data)
	m.KeyFingerprint = KeyFingerprint(key)
	return nil
}

// VerifyManifestSignature verifies the HMAC-SHA256 signature on a manifest.
func VerifyManifestSignature(m *Manifest, key [32]byte) error {
	if m.Signature == "" {
		return fmt.Errorf("manifest has no signature")
	}

	sig := m.Signature
	fp := m.KeyFingerprint
	m.Signature = ""
	m.KeyFingerprint = ""

	data, err := json.Marshal(m)
	m.Signature = sig
	m.KeyFingerprint = fp
	if err != nil {
		return fmt.Errorf("marshal manifest for verification: %w", err)
	}

	if !VerifyManifest(key, data, sig) {
		return fmt.Errorf("manifest signature verification failed")
	}

	expectedFP := KeyFingerprint(key)
	if fp != "" && fp != expectedFP {
		return fmt.Errorf("key fingerprint mismatch: manifest has %s, current key is %s", fp, expectedFP)
	}

	return nil
}
