package chunkfmt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"
)

// requireSignedManifests is the process-wide strict-mode flag (EBS-126). When
// set, every manifest read path rejects unsigned legacy manifests. It defaults
// to false (backward compatible) and is normally configured once at startup
// from EBS_REQUIRE_SIGNED_MANIFESTS via SetRequireSignedManifests. It's an
// atomic so a config hot-reload or a test can flip it without a data race.
var requireSignedManifests atomic.Bool

// SetRequireSignedManifests sets the process-wide strict-mode flag. Call once at
// startup (main reads EBS_REQUIRE_SIGNED_MANIFESTS) — and from tests.
func SetRequireSignedManifests(v bool) { requireSignedManifests.Store(v) }

// RequireSignedManifests reports the current strict-mode setting.
func RequireSignedManifests() bool { return requireSignedManifests.Load() }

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
	// PathFormat says how an agent backup's index names encode file paths.
	// Zero (absent) is the original "/" -> "__" scheme; PathFormatEscaped is the
	// reversible one (EBS-203).
	PathFormat int `json:"path_format,omitempty"`
}

// PathFormatEscaped is the agent index-name encoding that escapes % and _ before
// turning / into __, so any path round-trips exactly.
const PathFormatEscaped = 2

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

// ErrManifestExists is returned by WriteManifestNew when the snapshot already
// has an index.json.
var ErrManifestExists = errors.New("snapshot already has a manifest")

// linkFile is a variable so a test can simulate a filesystem without hard links.
var linkFile = os.Link

// WriteManifestNew publishes index.json the way WriteManifest does, but never
// replaces one that is already there: the temp file is hard-linked into place,
// which fails if the name is taken, so a finished backup cannot be overwritten
// even by a racing writer (EBS-202).
func WriteManifestNew(dir string, m *Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "index.json.*.tmp")
	if err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return fmt.Errorf("write manifest: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write manifest: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	final := filepath.Join(dir, "index.json")
	err = linkFile(tmp.Name(), final)
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrExist) {
		return ErrManifestExists
	}
	// No hard links here (exFAT/vfat rotation disks, some SMB/NFS mounts). The
	// session manager allows one live writer per snapshot folder, so checking
	// first and then renaming is safe.
	if _, serr := os.Lstat(final); serr == nil {
		return ErrManifestExists
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	return nil
}

func ReadManifest(dir string) (*Manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return nil, err
	}
	return ParseManifest(data)
}

// ParseManifest reads a manifest from the bytes of an index.json already in
// hand, so a caller that hashed those bytes checks that same content.
func ParseManifest(data []byte) (*Manifest, error) {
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
		// A file that cannot be read fails the manifest: dropping it would
		// publish a signed, "complete" snapshot that lacks it.
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		f, err := os.Open(filepath.Join(snapDir, e.Name()))
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		m.Files = append(m.Files, ManifestFile{
			Filename: e.Name(),
			Size:     info.Size(),
			CSum:     hex.EncodeToString(h.Sum(nil)),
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

// ErrManifestUnsigned is returned by EnforceManifestSignature when strict mode
// (require_signed_manifests) is on and a legacy, unsigned manifest is read. It
// is distinct from a signature-verification failure so callers can message the
// two cases differently.
var ErrManifestUnsigned = fmt.Errorf("manifest is unsigned and strict mode requires a signature")

// EnforceManifestSignature applies the read-time manifest-signature policy
// (EBS-126, RR-06) in one place so every read path enforces it identically:
//
//   - A SIGNED manifest is always verified; a tampered/invalid signature is
//     rejected regardless of mode (this was already the behavior — SA-006).
//   - An UNSIGNED (legacy) manifest is accepted only when requireSigned is
//     false. When requireSigned is true it is rejected with ErrManifestUnsigned,
//     closing the gap where a stripped-signature manifest was trusted on read.
//
// The default (requireSigned=false) preserves backward compatibility: existing
// datastores with pre-signing snapshots keep restoring. Operators that have
// fully migrated to signed manifests flip the flag to fail closed on any
// unsigned manifest.
func EnforceManifestSignature(m *Manifest, key [32]byte, requireSigned bool) error {
	if m.Signature == "" {
		if requireSigned {
			return ErrManifestUnsigned
		}
		return nil
	}
	return VerifyManifestSignature(m, key)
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

// EnforceManifestSignatureStream is the O(1)-RAM streaming equivalent of
// EnforceManifestSignature. It computes the exact HMAC-SHA256 of json.Marshal(m)
// (with Signature and KeyFingerprint cleared) by streaming ManifestFile entries
// from iterFiles instead of holding m.Files in memory.
func EnforceManifestSignatureStream(m *Manifest, filesNonNull bool, iterFiles func(emit func(ManifestFile) error) error, key [32]byte, requireSigned bool) error {
	if m.Signature == "" {
		if requireSigned {
			return ErrManifestUnsigned
		}
		return nil
	}
	return VerifyManifestSignatureStream(m, filesNonNull, iterFiles, key)
}

// VerifyManifestSignatureStream verifies the HMAC-SHA256 signature on m while
// streaming its Files slice from iterFiles in O(1) RAM.
func VerifyManifestSignatureStream(m *Manifest, filesNonNull bool, iterFiles func(emit func(ManifestFile) error) error, key [32]byte) error {
	if m.Signature == "" {
		return fmt.Errorf("manifest has no signature")
	}
	mac := hmac.New(sha256.New, key[:])
	if err := writeManifestForSigning(mac, m, filesNonNull, iterFiles); err != nil {
		return fmt.Errorf("marshal manifest for verification: %w", err)
	}
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(m.Signature)) {
		return fmt.Errorf("manifest signature verification failed")
	}
	expectedFP := KeyFingerprint(key)
	if m.KeyFingerprint != "" && m.KeyFingerprint != expectedFP {
		return fmt.Errorf("key fingerprint mismatch: manifest has %s, current key is %s", m.KeyFingerprint, expectedFP)
	}
	return nil
}

func isSimpleJSONASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b >= 0x80 || b == '"' || b == '\\' || b == '<' || b == '>' || b == '&' {
			return false
		}
	}
	return true
}

func appendJSONString(dst []byte, s string) ([]byte, error) {
	if isSimpleJSONASCII(s) {
		dst = append(dst, '"')
		dst = append(dst, s...)
		dst = append(dst, '"')
		return dst, nil
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return append(dst, raw...), nil
}

func writeManifestForSigning(w io.Writer, m *Manifest, filesNonNull bool, iterFiles func(emit func(ManifestFile) error) error) error {
	btJSON, err := json.Marshal(m.BackupType)
	if err != nil {
		return err
	}
	idJSON, err := json.Marshal(m.BackupID)
	if err != nil {
		return err
	}
	timeJSON, err := json.Marshal(m.BackupTime)
	if err != nil {
		return err
	}
	createdJSON, err := json.Marshal(m.CreatedAt)
	if err != nil {
		return err
	}

	buf := make([]byte, 0, 64<<10)
	flush := func() error {
		if len(buf) == 0 {
			return nil
		}
		_, werr := w.Write(buf)
		buf = buf[:0]
		return werr
	}

	buf = append(buf, `{"backup_type":`...)
	buf = append(buf, btJSON...)
	buf = append(buf, `,"backup_id":`...)
	buf = append(buf, idJSON...)
	buf = append(buf, `,"backup_time":`...)
	buf = append(buf, timeJSON...)
	buf = append(buf, `,"files":`...)

	if !filesNonNull {
		buf = append(buf, "null"...)
	} else {
		buf = append(buf, '[')
		first := true
		if iterFiles != nil {
			if err := iterFiles(func(mf ManifestFile) error {
				if !first {
					buf = append(buf, ',')
				}
				first = false
				buf = append(buf, `{"filename":`...)
				var aerr error
				buf, aerr = appendJSONString(buf, mf.Filename)
				if aerr != nil {
					return aerr
				}
				buf = append(buf, `,"size":`...)
				buf = strconv.AppendInt(buf, mf.Size, 10)
				buf = append(buf, `,"csum":`...)
				buf, aerr = appendJSONString(buf, mf.CSum)
				if aerr != nil {
					return aerr
				}
				buf = append(buf, '}')
				if len(buf) >= 32<<10 {
					return flush()
				}
				return nil
			}); err != nil {
				return err
			}
		}
		buf = append(buf, ']')
	}

	buf = append(buf, `,"chunk_count":`...)
	buf = strconv.AppendInt(buf, m.ChunkCount, 10)
	buf = append(buf, `,"total_size":`...)
	buf = strconv.AppendInt(buf, m.TotalSize, 10)
	buf = append(buf, `,"created_at":`...)
	buf = append(buf, createdJSON...)
	buf = append(buf, `,"encrypted":`...)
	if m.Encrypted {
		buf = append(buf, "true"...)
	} else {
		buf = append(buf, "false"...)
	}
	if m.PathFormat != 0 {
		buf = append(buf, `,"path_format":`...)
		buf = strconv.AppendInt(buf, int64(m.PathFormat), 10)
	}
	buf = append(buf, '}')
	return flush()
}

// StreamManifest opens dir/index.json and streams its ManifestFile entries one
// at a time to onFile without materializing Manifest.Files in memory. It
// returns the Manifest metadata (with Files left empty) and whether the JSON
// "files" field was a non-null array.
func StreamManifest(dir string, onFile func(ManifestFile) error) (*Manifest, bool, error) {
	f, err := os.Open(filepath.Join(dir, "index.json"))
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	return StreamManifestReader(f, onFile)
}

// StreamManifestReader decodes a raw manifest JSON object from r one
// ManifestFile at a time without materializing Manifest.Files in memory.
func StreamManifestReader(r io.Reader, onFile func(ManifestFile) error) (*Manifest, bool, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, false, fmt.Errorf("parse manifest: expected JSON object")
	}
	var (
		m            Manifest
		filesNonNull bool
	)
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, false, fmt.Errorf("parse manifest: expected object key")
		}
		switch key {
		case "backup_type":
			if err := dec.Decode(&m.BackupType); err != nil {
				return nil, false, err
			}
		case "backup_id":
			if err := dec.Decode(&m.BackupID); err != nil {
				return nil, false, err
			}
		case "backup_time":
			var bt time.Time
			if err := dec.Decode(&bt); err != nil {
				return nil, false, err
			}
			m.BackupTime = bt
		case "files":
			ftok, err := dec.Token()
			if err != nil {
				return nil, false, err
			}
			if ftok == nil {
				filesNonNull = false
				continue
			}
			if d, ok := ftok.(json.Delim); !ok || d != '[' {
				return nil, false, fmt.Errorf("parse manifest: expected files array")
			}
			filesNonNull = true
			for dec.More() {
				var mf ManifestFile
				if err := dec.Decode(&mf); err != nil {
					return nil, false, err
				}
				if onFile != nil {
					if err := onFile(mf); err != nil {
						return nil, false, err
					}
				}
			}
			if _, err := dec.Token(); err != nil { // closing ']'
				return nil, false, err
			}
		case "chunk_count":
			if err := dec.Decode(&m.ChunkCount); err != nil {
				return nil, false, err
			}
		case "total_size":
			if err := dec.Decode(&m.TotalSize); err != nil {
				return nil, false, err
			}
		case "created_at":
			var ct time.Time
			if err := dec.Decode(&ct); err != nil {
				return nil, false, err
			}
			m.CreatedAt = ct
		case "signature":
			if err := dec.Decode(&m.Signature); err != nil {
				return nil, false, err
			}
		case "key_fingerprint":
			if err := dec.Decode(&m.KeyFingerprint); err != nil {
				return nil, false, err
			}
		case "encrypted":
			if err := dec.Decode(&m.Encrypted); err != nil {
				return nil, false, err
			}
		case "path_format":
			if err := dec.Decode(&m.PathFormat); err != nil {
				return nil, false, err
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, false, err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, false, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, false, fmt.Errorf("parse manifest: unexpected trailing token %v", tok)
		}
		return nil, false, err
	}
	return &m, filesNonNull, nil
}
