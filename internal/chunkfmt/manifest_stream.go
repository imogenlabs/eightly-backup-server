package chunkfmt

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const dirReadBatchSize = 4096

// StreamManifestAndHash opens dir/index.json once, hashes its exact raw bytes
// with SHA-256 while streaming its JSON fields one ManifestFile at a time, and
// returns the manifest header, whether "files" was a non-null array, the
// lowercase hex SHA-256 of index.json, and any error.
func StreamManifestAndHash(dir string, onFile func(ManifestFile) error) (*Manifest, bool, string, error) {
	f, err := os.Open(filepath.Join(dir, "index.json"))
	if err != nil {
		return nil, false, "", err
	}
	defer f.Close()
	return StreamManifestReaderAndHash(f, onFile)
}

// StreamManifestReaderAndHash hashes every byte of r with SHA-256 while
// streaming a manifest JSON object in O(1) RAM.
func StreamManifestReaderAndHash(r io.Reader, onFile func(ManifestFile) error) (*Manifest, bool, string, error) {
	h := sha256.New()
	tr := io.TeeReader(r, h)
	m, filesNonNull, err := StreamManifestReader(tr, onFile)
	if err != nil {
		return nil, false, "", err
	}
	// Drain any trailing whitespace not read by json.Decoder so the hash
	// matches sha256.Sum256(os.ReadFile("index.json")) byte for byte.
	if _, err := io.Copy(io.Discard, tr); err != nil {
		return nil, false, "", err
	}
	return m, filesNonNull, hex.EncodeToString(h.Sum(nil)), nil
}

// StreamBuildSignWriteManifest builds, optionally signs with hmacKey, and
// atomically writes dir/index.json in a single streaming pass using O(1) RAM,
// regardless of how many files the snapshot holds.
//
// The caller populates the header fields of m (BackupType, BackupID,
// BackupTime, ChunkCount, Encrypted, PathFormat; CreatedAt defaults to UTC now
// when zero). On success m.TotalSize, m.CreatedAt, and (when hmacKey != nil)
// m.Signature and m.KeyFingerprint are updated, m.Files is left nil, and the
// number of recorded files is returned.
//
// If iterFiles is nil, dir is scanned in fixed-size ReadDir batches and every
// regular file (excluding index.json and this call's temp file) is stream-hashed
// with SHA-256. If exclusive is true, publishing uses hard-link semantics and
// returns ErrManifestExists if dir/index.json already exists (like
// WriteManifestNew); otherwise it atomically replaces dir/index.json (like
// WriteManifest).
func StreamBuildSignWriteManifest(dir string, m *Manifest, hmacKey *[32]byte, exclusive bool, iterFiles func(emit func(ManifestFile) error) error) (int64, error) {
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	m.TotalSize = 0
	m.Signature = ""
	m.KeyFingerprint = ""
	m.Files = nil

	btJSON, err := json.Marshal(m.BackupType)
	if err != nil {
		return 0, fmt.Errorf("marshal backup_type: %w", err)
	}
	idJSON, err := json.Marshal(m.BackupID)
	if err != nil {
		return 0, fmt.Errorf("marshal backup_id: %w", err)
	}
	timeJSON, err := json.Marshal(m.BackupTime)
	if err != nil {
		return 0, fmt.Errorf("marshal backup_time: %w", err)
	}
	createdJSON, err := json.Marshal(m.CreatedAt)
	if err != nil {
		return 0, fmt.Errorf("marshal created_at: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "index.json.*.tmp")
	if err != nil {
		return 0, fmt.Errorf("write manifest: %w", err)
	}
	tmpName := tmp.Name()
	tmpBase := filepath.Base(tmpName)
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return 0, fmt.Errorf("write manifest: %w", err)
	}

	bw := bufio.NewWriterSize(tmp, 64<<10)
	var (
		mac    hash.Hash
		macBuf []byte
	)
	if hmacKey != nil {
		mac = hmac.New(sha256.New, hmacKey[:])
		macBuf = make([]byte, 0, 64<<10)
	}
	flushMAC := func() {
		if mac != nil && len(macBuf) > 0 {
			mac.Write(macBuf)
			macBuf = macBuf[:0]
		}
	}

	outBuf := make([]byte, 0, 64<<10)
	flushOut := func() error {
		if len(outBuf) == 0 {
			return nil
		}
		_, werr := bw.Write(outBuf)
		outBuf = outBuf[:0]
		return werr
	}

	// Prefix up to "files":
	outBuf = append(outBuf, "{\n  \"backup_type\": "...)
	outBuf = append(outBuf, btJSON...)
	outBuf = append(outBuf, ",\n  \"backup_id\": "...)
	outBuf = append(outBuf, idJSON...)
	outBuf = append(outBuf, ",\n  \"backup_time\": "...)
	outBuf = append(outBuf, timeJSON...)
	outBuf = append(outBuf, ",\n  \"files\": "...)

	if mac != nil {
		macBuf = append(macBuf, `{"backup_type":`...)
		macBuf = append(macBuf, btJSON...)
		macBuf = append(macBuf, `,"backup_id":`...)
		macBuf = append(macBuf, idJSON...)
		macBuf = append(macBuf, `,"backup_time":`...)
		macBuf = append(macBuf, timeJSON...)
		macBuf = append(macBuf, `,"files":`...)
	}

	var fileCount int64
	emit := func(mf ManifestFile) error {
		if fileCount == 0 {
			outBuf = append(outBuf, "[\n"...)
			if mac != nil {
				macBuf = append(macBuf, '[')
			}
		} else {
			outBuf = append(outBuf, ",\n"...)
			if mac != nil {
				macBuf = append(macBuf, ',')
			}
		}
		fileCount++
		m.TotalSize += mf.Size

		var aerr error
		outBuf = append(outBuf, "    {\n      \"filename\": "...)
		outBuf, aerr = appendJSONString(outBuf, mf.Filename)
		if aerr != nil {
			return aerr
		}
		outBuf = append(outBuf, ",\n      \"size\": "...)
		outBuf = strconv.AppendInt(outBuf, mf.Size, 10)
		outBuf = append(outBuf, ",\n      \"csum\": "...)
		outBuf, aerr = appendJSONString(outBuf, mf.CSum)
		if aerr != nil {
			return aerr
		}
		outBuf = append(outBuf, "\n    }"...)
		if len(outBuf) >= 32<<10 {
			if err := flushOut(); err != nil {
				return err
			}
		}

		if mac != nil {
			macBuf = append(macBuf, `{"filename":`...)
			macBuf, aerr = appendJSONString(macBuf, mf.Filename)
			if aerr != nil {
				return aerr
			}
			macBuf = append(macBuf, `,"size":`...)
			macBuf = strconv.AppendInt(macBuf, mf.Size, 10)
			macBuf = append(macBuf, `,"csum":`...)
			macBuf, aerr = appendJSONString(macBuf, mf.CSum)
			if aerr != nil {
				return aerr
			}
			macBuf = append(macBuf, '}')
			if len(macBuf) >= 32<<10 {
				flushMAC()
			}
		}
		return nil
	}

	if iterFiles != nil {
		if err := iterFiles(emit); err != nil {
			tmp.Close()
			return 0, err
		}
	} else {
		if err := scanSnapshotFilesStream(dir, tmpBase, emit); err != nil {
			tmp.Close()
			return 0, err
		}
	}

	if fileCount == 0 {
		outBuf = append(outBuf, "null"...)
		if mac != nil {
			macBuf = append(macBuf, "null"...)
		}
	} else {
		outBuf = append(outBuf, "\n  ]"...)
		if mac != nil {
			macBuf = append(macBuf, ']')
		}
	}

	if mac != nil {
		macBuf = append(macBuf, `,"chunk_count":`...)
		macBuf = strconv.AppendInt(macBuf, m.ChunkCount, 10)
		macBuf = append(macBuf, `,"total_size":`...)
		macBuf = strconv.AppendInt(macBuf, m.TotalSize, 10)
		macBuf = append(macBuf, `,"created_at":`...)
		macBuf = append(macBuf, createdJSON...)
		macBuf = append(macBuf, `,"encrypted":`...)
		if m.Encrypted {
			macBuf = append(macBuf, "true"...)
		} else {
			macBuf = append(macBuf, "false"...)
		}
		if m.PathFormat != 0 {
			macBuf = append(macBuf, `,"path_format":`...)
			macBuf = strconv.AppendInt(macBuf, int64(m.PathFormat), 10)
		}
		macBuf = append(macBuf, '}')
		flushMAC()
		m.Signature = hex.EncodeToString(mac.Sum(nil))
		m.KeyFingerprint = KeyFingerprint(*hmacKey)
	}

	outBuf = append(outBuf, ",\n  \"chunk_count\": "...)
	outBuf = strconv.AppendInt(outBuf, m.ChunkCount, 10)
	outBuf = append(outBuf, ",\n  \"total_size\": "...)
	outBuf = strconv.AppendInt(outBuf, m.TotalSize, 10)
	outBuf = append(outBuf, ",\n  \"created_at\": "...)
	outBuf = append(outBuf, createdJSON...)
	if m.Signature != "" {
		outBuf = append(outBuf, ",\n  \"signature\": "...)
		var aerr error
		outBuf, aerr = appendJSONString(outBuf, m.Signature)
		if aerr != nil {
			tmp.Close()
			return 0, aerr
		}
	}
	if m.KeyFingerprint != "" {
		outBuf = append(outBuf, ",\n  \"key_fingerprint\": "...)
		var aerr error
		outBuf, aerr = appendJSONString(outBuf, m.KeyFingerprint)
		if aerr != nil {
			tmp.Close()
			return 0, aerr
		}
	}
	outBuf = append(outBuf, ",\n  \"encrypted\": "...)
	if m.Encrypted {
		outBuf = append(outBuf, "true"...)
	} else {
		outBuf = append(outBuf, "false"...)
	}
	if m.PathFormat != 0 {
		outBuf = append(outBuf, ",\n  \"path_format\": "...)
		outBuf = strconv.AppendInt(outBuf, int64(m.PathFormat), 10)
	}
	outBuf = append(outBuf, "\n}"...)

	if err := flushOut(); err != nil {
		tmp.Close()
		return 0, fmt.Errorf("write manifest: %w", err)
	}
	if err := bw.Flush(); err != nil {
		tmp.Close()
		return 0, fmt.Errorf("write manifest: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return 0, fmt.Errorf("write manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("write manifest: %w", err)
	}

	final := filepath.Join(dir, "index.json")
	if exclusive {
		err = linkFile(tmpName, final)
		if err == nil {
			return fileCount, nil
		}
		if errors.Is(err, os.ErrExist) {
			return 0, ErrManifestExists
		}
		if _, serr := os.Lstat(final); serr == nil {
			return 0, ErrManifestExists
		}
		if err := os.Rename(tmpName, final); err != nil {
			return 0, fmt.Errorf("write manifest: %w", err)
		}
		return fileCount, nil
	}
	if err := os.Rename(tmpName, final); err != nil {
		return 0, fmt.Errorf("write manifest: %w", err)
	}
	return fileCount, nil
}

func scanSnapshotFilesStream(snapDir, skipName string, emit func(ManifestFile) error) error {
	d, err := os.Open(snapDir)
	if err != nil {
		return err
	}
	defer d.Close()

	copyBuf := make([]byte, 32<<10)
	h := sha256.New()
	for {
		entries, rerr := d.ReadDir(dirReadBatchSize)
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || name == "index.json" || name == skipName {
				continue
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			f, err := os.Open(filepath.Join(snapDir, name))
			if err != nil {
				return err
			}
			h.Reset()
			_, copyErr := io.CopyBuffer(h, f, copyBuf)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if err := emit(ManifestFile{
				Filename: name,
				Size:     info.Size(),
				CSum:     hex.EncodeToString(h.Sum(nil)),
			}); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}
