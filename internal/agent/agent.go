// Package agent is the cross-platform Eight.ly backup agent: it chunks and
// uploads files (and Docker volumes) from a Linux/macOS/Windows host to an EBS
// server over its token-authed API, and restores them back. Snapshotting is
// pluggable (passthrough everywhere; VSS on Windows) and pre/post hooks enable
// app-consistent dumps.
package agent

import (
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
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

	// MasterKey is the datastore's 32-byte master key (the contents of
	// {datastore}/.ebs-key), required on restore to verify the manifest's
	// HMAC-SHA256 signature before any bytes are written (EBS-106). When set,
	// a restore refuses an unsigned or tampered manifest. Leave nil/empty to
	// skip verification (legacy/unsigned datastores only).
	MasterKey []byte
}

type BackupResult struct {
	BackupID     string `json:"backup_id"`
	Timestamp    string `json:"timestamp"`
	Files        int    `json:"files"`
	ChunksTotal  int    `json:"chunks_total"`
	ChunksPushed int    `json:"chunks_pushed"`
	BytesRead    int64  `json:"bytes_read"`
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
	logf := func(f string, a ...interface{}) {
		if log != nil {
			log(fmt.Sprintf(f, a...))
		}
	}
	id := cfg.BackupID
	if id == "" {
		id = hostname()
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

	files, err := collectSources(sources)
	if err != nil {
		return nil, err
	}
	for _, vol := range cfg.Volumes {
		vfiles, verr := collectVolume(vol)
		if verr != nil {
			return nil, verr
		}
		files = append(files, vfiles...)
		logf("docker volume %s: %d files", vol, len(vfiles))
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("nothing to back up: no files found in %s", strings.Join(append(append([]string{}, cfg.Paths...), cfg.Volumes...), ", "))
	}
	if err := checkIndexNames(files); err != nil {
		return nil, err
	}
	for _, f := range files {
		// Read through the snapshot (a no-op passthrough unless VSS is active);
		// the rel key is always the original so restore is layout-stable.
		if err := backupFile(client, sessionID, snap.mapPath(f.abs), f.rel, result, logf); err != nil {
			return nil, fmt.Errorf("back up %s: %w", f.rel, err)
		}
		result.Files++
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

type fileEntry struct{ abs, rel string }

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
	return collectSources(resolveSources(paths))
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

func collectSources(srcs []source) ([]fileEntry, error) {
	var out []fileEntry
	for _, s := range srcs {
		p := s.given
		info, err := os.Stat(s.read)
		if err != nil {
			return nil, err
		}
		// Read from where a link points: filepath.Walk does not follow a
		// symlinked root, so /etc on a Mac (a link to /private/etc) used to back
		// up nothing. The files keep the name the user gave (EBS-214).
		root := s.read
		if !info.IsDir() {
			out = append(out, fileEntry{abs: root, rel: filepath.Base(p)})
			continue
		}
		prefix := sourceName(p)
		err = filepath.Walk(root, func(path string, fi os.FileInfo, werr error) error {
			if werr != nil {
				return werr
			}
			if fi.IsDir() || !fi.Mode().IsRegular() {
				return nil
			}
			rel, rerr := filepath.Rel(root, path)
			if rerr != nil {
				return rerr
			}
			out = append(out, fileEntry{abs: path, rel: prefix + filepath.ToSlash(rel)})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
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

func backupFile(c *client, sessionID, abs, rel string, result *BackupResult, logf func(string, ...interface{})) error {
	f, err := os.Open(abs)
	if err != nil {
		return err
	}
	defer f.Close()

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

	err = chunkfmt.NewChunker(avgChunkSize).ScanStream(f, func(info chunkfmt.ChunkInfo, data []byte) error {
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
		return err
	}
	if err := flush(); err != nil {
		return err
	}

	didx, err := encodeDynamicIndex(entries)
	if err != nil {
		return err
	}
	return c.UploadFile(sessionID, "dynamic-index", encodeIndexName(rel), didx)
}

// runHooks executes operator-supplied pre/post backup commands.
//
// SECURITY (SA-031 / EBS-102): hook bodies are deliberately run through a shell
// ("sh -c" / "cmd /C") because their entire purpose is shell-shaped work —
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
		var cmd *exec.Cmd
		// `h` is an admin-configured pre/post backup hook command. Running the
		// operator's own hook through a shell is the intended feature (parity
		// with restic hooks); the admin already owns the host.
		if runtime.GOOS == "windows" {
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			cmd = exec.Command("cmd", "/C", h)
		} else {
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			cmd = exec.Command("sh", "-c", h)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s-hook %q failed: %v: %s", phase, h, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
