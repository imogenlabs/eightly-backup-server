package agent

import (
	"bytes"
	"fmt"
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
		out, err := os.Create(outPath)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			dig := fmt.Sprintf("%x", e.Digest)
			data, derr := client.GetChunk(cfg.Datastore, dig)
			if derr != nil {
				out.Close()
				return nil, fmt.Errorf("download chunk %s for %s: %w", dig[:12], rel, derr)
			}
			n, werr := out.Write(data)
			if werr != nil {
				out.Close()
				return nil, werr
			}
			result.BytesWritten += int64(n)
		}
		out.Close()
		result.Files++
		logf("restored %s", rel)
	}
	return result, nil
}
