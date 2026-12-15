// Package agent is the cross-platform Eight.ly backup agent: it chunks and
// uploads files (and Docker volumes) from a Linux/macOS/Windows host to an EBS
// server over its token-authed API, and restores them back. Snapshotting is
// pluggable (passthrough everywhere; VSS on Windows) and pre/post hooks enable
// app-consistent dumps.
package agent

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Config describes one backup/restore run.
type Config struct {
	Host         string   // EBS server host
	Port         int      // EBS server port
	Token        string   // bearer API token
	Fingerprint  string   // pinned TLS fingerprint (TOFU when empty)
	AllowPrivate bool     // permit a server on a loopback/RFC1918/link-local address (SSRF guard opt-in)
	Datastore    string   // target datastore on the server
	BackupID     string   // group id (defaults to hostname)
	Paths        []string // files/dirs to back up
	Volumes      []string // docker volume names to back up
	Snapshot     bool     // take a point-in-time snapshot (VSS on Windows)
	PreHooks     []string // shell commands run before backup (app-consistent dumps)
	PostHooks    []string // shell commands run after backup

	// Restore: write over what is already in the destination (never a
	// folder), and leave out kinds of metadata.
	Overwrite         bool
	IgnoreACLs        bool
	IgnoreXattrs      bool
	IgnoreOwnership   bool
	IgnorePermissions bool

	// MasterKey is the datastore's 32-byte master key (the contents of
	// {datastore}/.ebs-key), required on restore to verify the manifest's
	// HMAC-SHA256 signature before any bytes are written (EBS-106). When set,
	// a restore refuses an unsigned or tampered manifest. Leave nil/empty to
	// skip verification (legacy/unsigned datastores only).
	MasterKey []byte

	// Sealed backups (EBS-238): client-side sealing with an owner-held password
	// or sealing recovery key.
	Seal                bool
	SealPasswordFile    string
	SealRecoveryKeyFile string
	SealConfigFile      string
}

type BackupResult struct {
	BackupID     string `json:"backup_id"`
	Timestamp    string `json:"timestamp"`
	Files        int    `json:"files"`
	ChunksTotal  int    `json:"chunks_total"`
	ChunksPushed int    `json:"chunks_pushed"`
	BytesRead    int64  `json:"bytes_read"`
	// Skipped counts what was found but not backed up: sockets, devices and
	// (on Windows) links inside a backed-up folder.
	Skipped int `json:"skipped"`
	// Links and Folders count what the backup keeps besides file contents.
	Links   int `json:"links"`
	Folders int `json:"folders"`
}

const avgChunkSize = 1 << 20 // 1 MiB average (power of two)

func hostname() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "host"
}

// Backup snapshots the configured paths and uploads them to the EBS server as a
// new "host" backup. Chunks already on the server are skipped (dedup); each file
// becomes a .didx index referencing its chunks.
func Backup(cfg Config, log func(string)) (*BackupResult, error) {
	if !cfg.Seal && (cfg.SealPasswordFile != "" || cfg.SealRecoveryKeyFile != "" || cfg.SealConfigFile != "") {
		return nil, usageErr("add -seal to seal this backup, or leave out the sealing options")
	}
	if cfg.Seal && cfg.SealRecoveryKeyFile != "" {
		return nil, usageErr("a sealed backup needs the sealing password; the recovery key is for restoring")
	}
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	id := cfg.BackupID
	if id == "" {
		id = hostname()
	}
	if cfg.Seal {
		return backupSealed(cfg, id, logf)
	}

	if err := runHooks("pre", cfg.PreHooks, logf); err != nil {
		return nil, err
	}

	client := newBackupClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z07:00")
	sessionID, err := client.CreateSession(cfg.Datastore, "host", id, ts, chunkfmt.PathFormatEscaped)
	if err != nil {
		return nil, fmt.Errorf("open backup session: %w", err)
	}

	result := &BackupResult{BackupID: id, Timestamp: ts}
	committed := false
	defer func() {
		if !committed {
			_ = client.CancelSession(sessionID)
		}
	}()

	// Resolve every source once: the snapshot shadows exactly the volumes
	// the walk then reads, even if a link changes during the run (EBS-214).
	sources := resolveSources(cfg.Paths)
	snap, err := newSnapshot(cfg.Snapshot, readPaths(sources), logf)
	if err != nil {
		return nil, err
	}
	defer snap.cleanup()

	rec := &metaRecorder{}
	files, skipped, err := collectSources(sources, rec)
	if err != nil {
		return nil, err
	}
	result.Skipped += skipped
	// A volume whose folder this user cannot read (Docker keeps it root-only)
	// is read through Docker instead, as a stream, after the files.
	var streamed []string
	for _, vol := range cfg.Volumes {
		vfiles, vskipped, verr := collectVolume(vol, rec)
		if errors.Is(verr, errVolumeNotReadable) {
			streamed = append(streamed, vol)
			continue
		}
		if verr != nil {
			return nil, verr
		}
		files = append(files, vfiles...)
		result.Skipped += vskipped
		logf("docker volume %s: %d files", vol, len(vfiles))
	}
	// A source of only folders or links is kept; one with nothing in it at
	// all is not a backup.
	if len(files) == 0 && len(streamed) == 0 && rec.links == 0 && rec.dirs <= rec.roots {
		return nil, fmt.Errorf("nothing to back up: no files found in %s", strings.Join(append(append([]string{}, cfg.Paths...), cfg.Volumes...), ", "))
	}
	if rec.conflict != nil {
		return nil, rec.conflict
	}
	if err := checkIndexNames(files); err != nil {
		return nil, err
	}
	roots := map[string]*os.Root{}
	defer func() {
		for _, r := range roots {
			r.Close()
		}
	}()
	for _, f := range files {
		// Read through the snapshot (a no-op passthrough unless VSS is active);
		// the rel key is always the original so restore is layout-stable.
		fh, err := openSourceFile(f, snap, roots)
		if errors.Is(err, errNotAFile) {
			result.Skipped++
			logf("skipped %s: it is no longer a regular file", displayPath(f))
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("back up %s: %w", f.rel, err)
		}
		err = backupOpenFile(client, sessionID, fh, f.rel, rec, result, logf)
		fh.Close()
		if err != nil {
			return nil, fmt.Errorf("back up %s: %w", f.rel, err)
		}
		result.Files++
	}
	if len(streamed) > 0 {
		names := make(map[string]string, len(files))
		for _, f := range files {
			names[encodeIndexName(f.rel)] = displayPath(f)
		}
		for _, vol := range streamed {
			// A hard link arrives with no contents: it is stored as a copy of
			// the index of the file it names, so it restores as that file.
			// Only the chunk list is kept (40 bytes a chunk), not the encoded
			// index with its 4 KiB header.
			indexes := map[string][]chunkfmt.DynamicEntry{}
			n, vskipped, err := streamVolume(vol, rec, func(rel string, r io.Reader, linkTo string) error {
				name := encodeIndexName(rel)
				if prev, dup := names[name]; dup {
					return fmt.Errorf("%s and %s would both be stored as %s; back them up in separate runs or with different -id", prev, rel, rel)
				}
				names[name] = rel
				if linkTo != "" {
					entries, ok := indexes[linkTo]
					if !ok {
						return fmt.Errorf("back up %s: it is a hard link to %s, which was not in the stream before it", rel, linkTo)
					}
					didx, err := encodeDynamicIndex(entries)
					if err != nil {
						return fmt.Errorf("back up %s: %w", rel, err)
					}
					if err := client.UploadFile(sessionID, "dynamic-index", name, didx); err != nil {
						return fmt.Errorf("back up %s: %w", rel, err)
					}
					result.Files++
					return nil
				}
				entries, err := backupStreamIndex(client, sessionID, r, rel, result, logf)
				if err != nil {
					return fmt.Errorf("back up %s: %w", rel, err)
				}
				indexes[rel] = entries
				result.Files++
				return nil
			})
			if err != nil {
				return nil, err
			}
			result.Skipped += vskipped
			rec.noAttrs = append(rec.noAttrs, "volume/"+vol)
			logf("docker volume %s: %d files, read through Docker (Docker does not pass on extended attributes or access lists, so they are not kept for this volume; run the agent as root so it can read the volume directly)", vol, n)
		}
	}
	if result.Skipped > 0 {
		what := "items that are not regular files"
		if result.Skipped == 1 {
			what = "item that is not a regular file"
		}
		kinds := "sockets and devices are not backed up"
		if runtime.GOOS == "windows" {
			kinds = "symbolic links, sockets and devices are not backed up on Windows"
		}
		logf("skipped %d %s (%s)", result.Skipped, what, kinds)
	}
	// Every file found may have been skipped (replaced by something else
	// before it was read): a backup holding nothing is not finished.
	if result.Files == 0 && rec.links == 0 && rec.dirs <= rec.roots {
		return nil, fmt.Errorf("nothing was backed up: every item found was skipped")
	}
	// What the backup keeps besides file contents. A backup is not finished
	// without it: a restore would lose folders, links and permissions.
	if rec.conflict != nil {
		return nil, rec.conflict
	}
	rec.settleHardLinks()
	mw, err := newMetaStreamWriter(metaHeader{OS: runtime.GOOS, NoAttrs: rec.noAttrs, Machine: machineID()}, func(partIdx int, partData []byte) error {
		if uerr := client.UploadFile(sessionID, "blob", metaPartName(partIdx), partData); uerr != nil {
			return fmt.Errorf("store the list of folders, links and permissions: %w", uerr)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, e := range rec.entries {
		if err := mw.WriteEntry(e); err != nil {
			mw.Abort()
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	result.Links, result.Folders = rec.links, rec.dirs
	if rec.droppedAttrs > 0 {
		logf("left out %d extended attributes or access lists (an attribute over 1 MiB per item or named with characters that are not UTF-8; an access list over 64 KiB, holding a NUL byte or characters that are not UTF-8)", rec.droppedAttrs)
	}
	if rec.unreadAttrs > 0 {
		logf("could not read %d extended attributes or access lists (this user or file system refused them); they are not kept", rec.unreadAttrs)
	}
	if runtime.GOOS == "windows" {
		logf("kept %d folders", rec.dirs)
		logf("kept %d items with their attributes and creation times, %d of them with owners and access lists", rec.winFiles, rec.winPerms)
		if rec.unreadWin > 0 {
			logf("could not read the attributes, owner or access list of %d items (this account was not allowed to); what could not be read is not kept", rec.unreadWin)
		}
	} else {
		logf("kept %d symbolic links and %d folders, with permissions, owners and times", rec.links, rec.dirs)
	}

	if err := client.FinishSession(sessionID); err != nil {
		return nil, fmt.Errorf("finish session: %w", err)
	}
	committed = true

	if err := runHooks("post", cfg.PostHooks, logf); err != nil {
		return result, err
	}
	logf("backup %s @ %s complete: %d files, %d/%d chunks uploaded, %d bytes",
		id, ts, result.Files, result.ChunksPushed, result.ChunksTotal, result.BytesRead)
	return result, nil
}

// fileEntry is a regular file found by a backup: abs is where it is read from,
// rel its name in the backup. root and inRoot, when set, are the source folder
// and the file's path inside it, so the file is opened through os.Root and a
// link swapped in after the walk cannot send the read elsewhere.
type fileEntry struct {
	abs, rel, root, inRoot string
	size                   int64
}

// newBackupClient is a seam so tests can point Backup at a plain-http server.
var newBackupClient = newClient

// checkIndexNames stops the run before anything uploads if two files would
// share an index on the server, rather than letting one silently replace the
// other.
func checkIndexNames(files []fileEntry) error {
	seen := make(map[string]fileEntry, len(files))
	for _, f := range files {
		name := encodeIndexName(f.rel)
		if prev, dup := seen[name]; dup {
			return fmt.Errorf("%s and %s would both be stored as %s; back them up in separate runs or with different -id",
				displayPath(prev), displayPath(f), f.rel)
		}
		seen[name] = f
	}
	return nil
}

// displayPath names a file as it sits on disk; volume files have no single host
// path, so they are shown by their backup path.
func displayPath(f fileEntry) string {
	if strings.HasPrefix(f.rel, "volume/") {
		return f.rel
	}
	if abs, err := filepath.Abs(f.abs); err == nil {
		return abs
	}
	return f.abs
}

// collectFiles expands the configured paths into a flat list of regular files.
// Each key is relative to the parent of its source, with forward slashes, so a
// source folder keeps its own name: /etc/app/config.json is app/config.json.
func collectFiles(paths []string) ([]fileEntry, error) {
	files, _, err := collectSources(resolveSources(paths), nil)
	return files, err
}

// source is a backup path as the user gave it and the path it is read from.
type source struct{ given, read string }

func resolveSources(paths []string) []source {
	out := make([]source, len(paths))
	for i, p := range paths {
		out[i] = source{given: p, read: resolveSource(p)}
	}
	return out
}

func readPaths(srcs []source) []string {
	out := make([]string, len(srcs))
	for i, s := range srcs {
		out[i] = s.read
	}
	return out
}

// collectSources lists the regular files under the sources and records each
// folder and symbolic link, with its permissions, owner and time, in rec. It
// counts what it skipped: sockets, devices and, on Windows, links.
func collectSources(srcs []source, rec *metaRecorder) ([]fileEntry, int, error) {
	var out []fileEntry
	skipped := 0
	for _, s := range srcs {
		p := s.given
		info, err := os.Stat(s.read)
		if err != nil {
			return nil, 0, err
		}
		// Read from where a link points: filepath.Walk does not follow a
		// symlinked root, so /etc on a Mac (a link to /private/etc) used to back
		// up nothing. The files keep the name the user gave (EBS-214).
		root := s.read
		if !info.IsDir() {
			var sz int64
			if info.Mode().IsRegular() && info.Size() > 0 {
				sz = info.Size()
			}
			out = append(out, fileEntry{abs: root, rel: filepath.Base(p), root: filepath.Dir(root), inRoot: filepath.Base(root), size: sz})
			continue
		}
		files, n, err := walkTree(root, sourceName(p), rec)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, files...)
		skipped += n
	}
	return out, skipped, nil
}

// walkTree lists the regular files under root, each named prefix plus its path,
// and records root itself (as prefix without its slash), every folder and every
// symbolic link in rec.
func walkTree(root, prefix string, rec *metaRecorder) ([]fileEntry, int, error) {
	var out []fileEntry
	skipped := 0
	err := filepath.Walk(root, func(path string, fi os.FileInfo, werr error) error {
		if werr != nil {
			return werr
		}
		if rec != nil && rec.limitErr != nil {
			return rec.limitErr
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		name := prefix + filepath.ToSlash(rel)
		if rel == "." {
			name = strings.TrimSuffix(prefix, "/")
		}
		if rel == "." && name != "" && rec != nil {
			rec.roots++
		}
		switch {
		case fi.IsDir():
			if name != "" && rec != nil {
				e := infoEntry(name, kindDir, fi)
				captureWinFolder(path, fi, &e, rec)
				var dropped int
				e.Xattrs, dropped = readXattrsPath(path)
				rec.unreadAttrs += dropped
				e.ACL, dropped = readACLPath(path)
				rec.unreadAttrs += dropped
				rec.add(e)
			}
		case fi.Mode().IsRegular():
			out = append(out, fileEntry{abs: path, rel: name, root: root, inRoot: rel, size: fi.Size()})
		case fi.Mode()&os.ModeSymlink != 0 && runtime.GOOS != "windows":
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if rec != nil {
				e := infoEntry(name, kindLink, fi)
				e.Target = target
				rec.add(e)
			}
		default:
			skipped++
		}
		if rec != nil {
			if rec.limitErr != nil {
				return rec.limitErr
			}
			if rec.maxEntries > 0 && len(out)+len(rec.entries) > rec.maxEntries {
				rec.limitErr = usageErr("source has more than %d entries; split this into several backups with their own -id", rec.maxEntries)
				return rec.limitErr
			}
		}
		return nil
	})
	return out, skipped, err
}

// isDriveVolume reports whether v is a local drive letter such as "C:", the
// only kind of volume a Windows snapshot may name. Anything else (a network
// share a link points at) never reaches the PowerShell that makes the shadow.
func isDriveVolume(v string) bool {
	return len(v) == 2 && v[1] == ':' && v[0] >= 'A' && v[0] <= 'Z'
}

// resolveSource is the path a backup source is actually read from: the target
// of a link, or the path itself. The Windows snapshot shadows the volumes of
// these paths, so it covers exactly what the backup reads.
func resolveSource(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	return p
}

// sourceName is the folder's own name plus a slash, or "" for a filesystem root
// (which has no name to keep).
func sourceName(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	name := filepath.Base(abs)
	if name == "." || strings.ContainsRune(name, filepath.Separator) {
		return ""
	}
	return name + "/"
}

// uploadBatchBytes is how much chunk data backupFile holds before it asks the
// server what it is missing. Peak memory is about this plus one chunk, whatever
// the file's size.
const uploadBatchBytes = 8 << 20

// errNotAFile means a file found by the walk was replaced, before it was read,
// by something that is not a regular file (a link, most often).
var errNotAFile = errors.New("not a regular file")

// openSourceFile opens a file found by the walk. Without a snapshot it is
// opened through os.Root on its source folder, refusing a link at any step, so
// nothing swapped in after the walk can make the backup read a file outside
// the folder being backed up.
func openSourceFile(f fileEntry, snap snapshot, roots map[string]*os.Root) (*os.File, error) {
	mapped := snap.mapPath(f.abs)
	var fh *os.File
	var err error
	if f.root == "" || mapped != f.abs {
		fh, err = os.Open(mapped)
	} else {
		r, ok := roots[f.root]
		if !ok {
			if r, err = os.OpenRoot(f.root); err != nil {
				return nil, err
			}
			roots[f.root] = r
		}
		fh, err = r.OpenFile(f.inRoot, os.O_RDONLY|noFollow, 0)
	}
	if err != nil {
		if isLinkError(err) {
			return nil, errNotAFile
		}
		// os.Root refuses a link that points outside the folder before it
		// would follow it; the file is then a link now, not an error.
		if r := roots[f.root]; r != nil {
			if fi, lerr := r.Lstat(f.inRoot); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return nil, errNotAFile
			}
		}
		return nil, err
	}
	if fi, err := fh.Stat(); err != nil || !fi.Mode().IsRegular() {
		fh.Close()
		if err != nil {
			return nil, err
		}
		return nil, errNotAFile
	}
	return fh, nil
}

// backupOpenFile records an open file's permissions, owner, time and
// attributes, read through the handle, then backs up its contents.
func backupOpenFile(c *client, sessionID string, fh *os.File, rel string, rec *metaRecorder, result *BackupResult, logf func(string, ...interface{})) error {
	fi, err := fh.Stat()
	if err != nil {
		return err
	}
	e := infoEntry(rel, kindFile, fi)
	var dropped int
	e.Xattrs, dropped = readXattrsFd(fh)
	if rec != nil {
		rec.unreadAttrs += dropped
		captureWin(fh, &e, rec)
	}
	e.ACL, dropped = readACLFd(fh)
	if rec != nil {
		rec.unreadAttrs += dropped
	}
	sum, err := backupStreamFileIndex(c, sessionID, fh, rel, result, logf)
	if err != nil {
		return err
	}
	if id, links, ok := fileIdentity(fh); ok {
		rec.noteHardLinkSum(rel, id, links, sum)
	}
	rec.add(e)
	return nil
}

// inlineBackupIndexEntries is the threshold above which backupStreamFileIndex
// spills .didx entries to a temp file so arbitrarily large source files (e.g.
// multi-TiB VM disks) upload their .didx in O(1) RAM (EBS-248).
const inlineBackupIndexEntries = 4096

// backupStreamFileIndex chunks one file's contents from f, uploads missing
// chunks, and uploads its .didx index in O(1) RAM regardless of file size.
// Returns the hardlink content digest (matching chunkSum(entries)).
func backupStreamFileIndex(c *client, sessionID string, f io.Reader, rel string, result *BackupResult, logf func(string, ...interface{})) ([32]byte, error) {
	var (
		inline  []chunkfmt.DynamicEntry
		tmpFile *os.File
		didxW   *chunkfmt.DynamicIndexFileWriter
		end     uint64
		sumHash = sha256.New()
		sumBuf  [8]byte
	)
	defer func() {
		if tmpFile != nil {
			name := tmpFile.Name()
			tmpFile.Close()
			os.Remove(name)
		}
	}()

	addEntry := func(e chunkfmt.DynamicEntry) error {
		binary.LittleEndian.PutUint64(sumBuf[:], e.EndOffset)
		sumHash.Write(sumBuf[:])
		sumHash.Write(e.Digest[:])

		if didxW != nil {
			return didxW.WriteEntry(e)
		}
		if len(inline) < inlineBackupIndexEntries {
			inline = append(inline, e)
			return nil
		}
		// Spill to a temp file so memory stays bounded for multi-TiB files.
		tf, err := os.CreateTemp("", "ebs-didx-*")
		if err != nil {
			return err
		}
		w, err := chunkfmt.NewDynamicIndexFileWriter(tf)
		if err != nil {
			name := tf.Name()
			tf.Close()
			os.Remove(name)
			return err
		}
		tmpFile, didxW = tf, w
		for _, prev := range inline {
			if err := didxW.WriteEntry(prev); err != nil {
				return err
			}
		}
		inline = nil
		return didxW.WriteEntry(e)
	}

	var (
		batch   = make([]byte, 0, uploadBatchBytes+4*avgChunkSize)
		lens    []int
		digests []string
	)
	flush := func() error {
		if len(digests) == 0 {
			return nil
		}
		missing, err := c.CheckChunks(sessionID, digests)
		if err != nil {
			return err
		}
		missingSet := make(map[string]bool, len(missing))
		for _, m := range missing {
			missingSet[m] = true
		}
		off := 0
		for i, dig := range digests {
			blob := batch[off : off+lens[i]]
			off += lens[i]
			if !missingSet[dig] {
				continue
			}
			compressed, cerr := chunkfmt.CompressChunk(blob)
			if cerr != nil {
				return cerr
			}
			if uerr := c.UploadChunk(sessionID, dig, compressed); uerr != nil {
				return uerr
			}
			result.ChunksPushed++
		}
		batch, lens, digests = batch[:0], lens[:0], digests[:0]
		return nil
	}

	err := chunkfmt.NewChunker(avgChunkSize).ScanStream(f, func(info chunkfmt.ChunkInfo, data []byte) error {
		end += uint64(info.Length)
		if err := addEntry(chunkfmt.DynamicEntry{EndOffset: end, Digest: info.Digest}); err != nil {
			return err
		}
		result.BytesRead += info.Length
		result.ChunksTotal++
		digests = append(digests, hex.EncodeToString(info.Digest[:]))
		lens = append(lens, len(data))
		batch = append(batch, data...)
		if len(batch) >= uploadBatchBytes {
			return flush()
		}
		return nil
	})
	if err != nil {
		return [32]byte{}, err
	}
	if err := flush(); err != nil {
		return [32]byte{}, err
	}

	if didxW != nil {
		size, err := didxW.Finish()
		if err != nil {
			return [32]byte{}, err
		}
		if err := c.UploadFileReader(sessionID, "dynamic-index", encodeIndexName(rel), tmpFile, size); err != nil {
			return [32]byte{}, err
		}
	} else {
		didx, err := encodeDynamicIndex(inline)
		if err != nil {
			return [32]byte{}, err
		}
		if err := c.UploadFile(sessionID, "dynamic-index", encodeIndexName(rel), didx); err != nil {
			return [32]byte{}, err
		}
	}

	var out [32]byte
	copy(out[:], sumHash.Sum(nil))
	return out, nil
}

// backupStreamIndex chunks one file's contents from r and uploads what the
// server lacks, then its index under rel. It returns the file's chunk list.
func backupStreamIndex(c *client, sessionID string, f io.Reader, rel string, result *BackupResult, logf func(string, ...interface{})) ([]chunkfmt.DynamicEntry, error) {
	var entries []chunkfmt.DynamicEntry
	var end uint64

	// The file is streamed: chunks collect into a batch, the server is asked which
	// of them it lacks, and only those are compressed and uploaded (digest is over
	// the plaintext, matching the chunk store).
	var (
		batch   = make([]byte, 0, uploadBatchBytes+4*avgChunkSize)
		lens    []int
		digests []string
	)
	flush := func() error {
		if len(digests) == 0 {
			return nil
		}
		missing, err := c.CheckChunks(sessionID, digests)
		if err != nil {
			return err
		}
		missingSet := make(map[string]bool, len(missing))
		for _, m := range missing {
			missingSet[m] = true
		}
		off := 0
		for i, dig := range digests {
			blob := batch[off : off+lens[i]]
			off += lens[i]
			if !missingSet[dig] {
				continue
			}
			compressed, cerr := chunkfmt.CompressChunk(blob)
			if cerr != nil {
				return cerr
			}
			if uerr := c.UploadChunk(sessionID, dig, compressed); uerr != nil {
				return uerr
			}
			result.ChunksPushed++
		}
		batch, lens, digests = batch[:0], lens[:0], digests[:0]
		return nil
	}

	err := chunkfmt.NewChunker(avgChunkSize).ScanStream(f, func(info chunkfmt.ChunkInfo, data []byte) error {
		end += uint64(info.Length)
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: end, Digest: info.Digest})
		result.BytesRead += info.Length
		result.ChunksTotal++
		digests = append(digests, hex.EncodeToString(info.Digest[:]))
		lens = append(lens, len(data))
		batch = append(batch, data...)
		if len(batch) >= uploadBatchBytes {
			return flush()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}

	didx, err := encodeDynamicIndex(entries)
	if err != nil {
		return nil, err
	}
	if err := c.UploadFile(sessionID, "dynamic-index", encodeIndexName(rel), didx); err != nil {
		return nil, err
	}
	return entries, nil
}

// runHooks executes operator-supplied pre/post backup commands.
//
// SECURITY (SA-031 / EBS-102): hook bodies are deliberately run through a shell
// ("sh -c" / "cmd /S /C") because their entire purpose is shell-shaped work —
// app-consistent dumps with pipes and redirects, e.g. `mysqldump db | gzip >
// /tmp/db.sql`. That convenience is only safe because hook strings are LOCAL to
// the host running the agent: they come exclusively from the operator's own
// `-pre`/`-post` CLI flags (see cmd/ebs-agent). They are NEVER sourced from the
// EBS server, an enrollment response, a manifest, or any other remote input —
// doing so would turn this into remote code execution. Any future change that
// lets these strings originate off-box MUST switch to argv exec (no shell) and
// drop this shell path.
func runHooks(phase string, hooks []string, logf func(string, ...interface{})) error {
	for _, h := range hooks {
		logf("%s-hook: %s", phase, h)
		cmd := hookCommand(h)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s-hook %q failed: %v: %s", phase, h, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
