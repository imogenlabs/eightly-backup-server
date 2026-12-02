package agent

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

type RestoreResult struct {
	Files        int   `json:"files"`
	BytesWritten int64 `json:"bytes_written"`
}

// newRestoreClient builds the EBS client used by Restore. It is a package
// variable so tests can drive the real Restore flow against an httptest server
// without TLS pinning; production always uses newClient.
var newRestoreClient = newClient

// validManifestFilename mirrors the server-side validFilename guard
// (pkg/api/backup/handlers.go): a manifest filename must be a single path
// component with no traversal segments and no absolute/volume prefix. A
// malicious server could otherwise hand us a filename like "..__..__etc__passwd"
// (which "__"→"/" turns into "../../etc/passwd") or an absolute path; either
// would let a restore escape dest and clobber arbitrary files — an
// RCE-adjacent write primitive (EBS-106).
func validManifestFilename(name string) bool {
	if name == "" {
		return false
	}
	// Reject absolute paths and Windows volume/UNC prefixes outright.
	if filepath.IsAbs(name) {
		return false
	}
	if filepath.VolumeName(name) != "" {
		return false
	}
	// A manifest filename is a single component — no directory separators of
	// either flavour, and no parent-directory traversal segments.
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	if filepath.Base(name) != name {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	return true
}

// confinedRestorePath joins rel under dest and proves the result stays inside
// dest, defeating traversal that survives the "__"→"/" rewrite. It rejects a
// path that resolves outside dest and refuses to follow a symlinked parent that
// escapes dest. The returned path is always within dest.
func confinedRestorePath(dest, rel string) (string, error) {
	// Anchor dest so the containment check is against a stable, absolute root.
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return "", fmt.Errorf("resolve dest %q: %w", dest, err)
	}

	rel = filepath.FromSlash(rel)
	if filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", fmt.Errorf("restore path escapes dest: %q is absolute", rel)
	}

	outPath := filepath.Join(absDest, rel)

	// Lexical containment: filepath.Rel from dest to outPath must not climb out.
	relCheck, err := filepath.Rel(absDest, outPath)
	if err != nil {
		return "", fmt.Errorf("restore path escapes dest: %q: %w", rel, err)
	}
	if relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", fmt.Errorf("restore path escapes dest: %q", rel)
	}

	// Symlink containment: resolve the existing parent chain and confirm it is
	// still under dest, so a symlinked directory created by an earlier restored
	// entry can't redirect a later write outside dest.
	parent := filepath.Dir(outPath)
	if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
		resolvedDest, derr := filepath.EvalSymlinks(absDest)
		if derr != nil {
			resolvedDest = absDest
		}
		rp, rerr := filepath.Rel(resolvedDest, resolvedParent)
		if rerr != nil || rp == ".." || strings.HasPrefix(rp, ".."+string(filepath.Separator)) || filepath.IsAbs(rp) {
			return "", fmt.Errorf("restore path escapes dest via symlinked parent: %q", rel)
		}
	}

	return outPath, nil
}

func encodeDynamicIndex(entries []chunkfmt.DynamicEntry) ([]byte, error) {
	var buf bytes.Buffer
	if err := chunkfmt.WriteDynamicIndex(&buf, entries); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Restore downloads a snapshot from the EBS server and reassembles its files
// under dest. backupID + timestamp identify the snapshot; pass an empty
// timestamp to restore the latest.
func Restore(cfg Config, timestamp, dest string, log func(string)) (*RestoreResult, error) {
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	client := newRestoreClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)

	if timestamp == "" {
		snaps, err := client.ListSnapshots(cfg.Datastore, "host", id)
		if err != nil {
			return nil, fmt.Errorf("list snapshots: %w", err)
		}
		if len(snaps) == 0 {
			return nil, fmt.Errorf("no snapshots for host/%s", id)
		}
		timestamp = snaps[len(snaps)-1] // latest
	}

	manifest, err := client.GetManifest(cfg.Datastore, "host", id, timestamp)
	if err != nil {
		return nil, fmt.Errorf("get manifest: %w", err)
	}

	// EBS-106: the manifest is server-supplied and drives every restore path, so
	// it is untrusted input. Verify its HMAC-SHA256 signature with the datastore
	// master key before acting on any filename. Without this a tampered or forged
	// manifest could redirect writes outside dest.
	if len(cfg.MasterKey) > 0 {
		if len(cfg.MasterKey) != 32 {
			return nil, fmt.Errorf("invalid master key: expected 32 bytes, got %d", len(cfg.MasterKey))
		}
		var mk chunkfmt.MasterKey
		copy(mk[:], cfg.MasterKey)
		// A keyed datastore always signs its manifests, so an unsigned manifest on
		// a keyed restore is itself suspect (a stripped signature). Require one
		// (EBS-126 strict semantics for the keyed agent path) so a forged unsigned
		// manifest can't slip past by simply omitting the signature field.
		if verr := chunkfmt.EnforceManifestSignature(manifest, mk.HMACKey(), true); verr != nil {
			return nil, fmt.Errorf("refusing to restore: manifest signature invalid: %w", verr)
		}
	}

	if manifest.PathFormat != 0 && manifest.PathFormat != chunkfmt.PathFormatEscaped {
		return nil, fmt.Errorf("this backup uses path format %d, which this agent is too old to restore", manifest.PathFormat)
	}

	result := &RestoreResult{}
	for _, mf := range manifest.Files {
		if !strings.HasSuffix(strings.ToLower(mf.Filename), ".didx") {
			continue
		}
		// Confine the restore target to dest. The "__"→"/" rewrite below turns
		// "__" sequences into separators, so traversal segments in the
		// server-supplied filename could otherwise escape dest (EBS-106).
		if !validManifestFilename(mf.Filename) {
			return nil, fmt.Errorf("refusing to restore: unsafe manifest filename %q", mf.Filename)
		}
		rel := legacyIndexName(mf.Filename)
		if manifest.PathFormat == chunkfmt.PathFormatEscaped {
			var derr error
			if rel, derr = decodeIndexName(mf.Filename); derr != nil {
				return nil, fmt.Errorf("refusing to restore: %w", derr)
			}
		}
		outPath, err := confinedRestorePath(dest, rel)
		if err != nil {
			return nil, fmt.Errorf("refusing to restore %q: %w", mf.Filename, err)
		}
		didx, err := client.GetFile(cfg.Datastore, "host", id, timestamp, mf.Filename)
		if err != nil {
			return nil, fmt.Errorf("download index %s: %w", mf.Filename, err)
		}
		entries, err := chunkfmt.ParseDynamicIndex(didx) // EOS-2453: both layouts
		if err != nil {
			return nil, fmt.Errorf("parse index %s: %w", mf.Filename, err)
		}

		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return nil, err
		}
		n, err := writeRestoredFile(outPath, entries, func(dig string) ([]byte, error) {
			return client.GetChunk(cfg.Datastore, dig)
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		result.BytesWritten += n
		result.Files++
		logf("restored %s", rel)
	}
	return result, nil
}

// writeRestoredFile assembles one file from its chunks.
//
// A file that does not exist yet is written to a hidden temporary file beside
// it and renamed into place only once every chunk has arrived, so a restore
// that fails part-way leaves no half-written new file behind. The temporary
// file is created as os.Create would create it, so the umask and any default
// ACL of the folder apply.
//
// A file that already exists is written in place, exactly as before (os.Create
// and stream), so it keeps its owner, permissions and access rules. What an
// overwrite should promise beyond that is an open product decision (EBS-192).
func writeRestoredFile(outPath string, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error)) (int64, error) {
	if prev, err := os.Lstat(outPath); err == nil && prev.Mode().IsRegular() {
		return writeInPlace(outPath, entries, fetch)
	}
	tmp, err := createRestoreTemp(filepath.Dir(outPath))
	if err != nil {
		return 0, err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	written, err := writeChunks(tmp, entries, fetch)
	if err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		done = true
		return 0, err
	}
	if err := os.Rename(tmp.Name(), outPath); err != nil {
		os.Remove(tmp.Name())
		done = true
		return 0, err
	}
	done = true
	return written, nil
}

// writeInPlace writes over an existing file the way the agent always has.
func writeInPlace(outPath string, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error)) (int64, error) {
	out, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	written, err := writeChunks(out, entries, fetch)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return written, err
}

func writeChunks(w io.Writer, entries []chunkfmt.DynamicEntry, fetch func(digest string) ([]byte, error)) (int64, error) {
	var written int64
	for _, e := range entries {
		dig := fmt.Sprintf("%x", e.Digest)
		data, err := fetch(dig)
		if err != nil {
			return written, fmt.Errorf("download chunk %s: %w", dig[:12], err)
		}
		n, err := w.Write(data)
		written += int64(n)
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// createRestoreTemp makes a new, uniquely named hidden file in dir, with the
// mode os.Create gives (0666 before the umask and the folder's default ACL).
// The name is short and fixed: the restored file's own name can already be
// near the 255-byte limit.
func createRestoreTemp(dir string) (*os.File, error) {
	for i := 0; i < 100; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		name := filepath.Join(dir, ".ebs-restore-"+hex.EncodeToString(b[:]))
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, err
	}
	return nil, fmt.Errorf("could not create a temporary file in %s", dir)
}
