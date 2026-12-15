package syncengine

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
)

// streamingPuller is optionally implemented by RemotePuller implementations
// (including *Client) to stream manifests and arbitrarily large index/blob
// files directly to disk in O(1) RAM.
type streamingPuller interface {
	StreamManifest(datastore, typ, id, ts string, onFile func(chunkfmt.ManifestFile) error) (*chunkfmt.Manifest, error)
	GetFileTo(datastore, typ, id, ts, filename string, dst io.Writer) (int64, error)
}

// RemotePuller is the read surface the engine needs from a remote EBS. The
// concrete *Client satisfies it; tests use a fake.
type RemotePuller interface {
	ListGroups(datastore string) ([]Group, error)
	ListSnapshots(datastore, typ, id string) ([]string, error)
	GetManifest(datastore, typ, id, ts string) (*chunkfmt.Manifest, error)
	GetFile(datastore, typ, id, ts, filename string) ([]byte, error)
	GetChunk(datastore, digest string) ([]byte, error)
}

type SyncResult struct {
	SnapshotsPulled  int      `json:"snapshots_pulled"`
	SnapshotsPushed  int      `json:"snapshots_pushed"`
	SnapshotsSkipped int      `json:"snapshots_skipped"`
	ChunksPulled     int      `json:"chunks_pulled"`
	ChunksPushed     int      `json:"chunks_pushed"`
	ChunksSkipped    int      `json:"chunks_skipped"`
	Errors           []string `json:"errors"`
}

// RunSync pulls every snapshot from remoteDatastore that is not already present
// in the local datastore at localPath. Chunks already in the local content store
// are not re-downloaded. A snapshot is built in a temp dir and atomically moved
// into place only on success, so a failed pull never leaves a partial snapshot.
func RunSync(localPath string, puller RemotePuller, remoteDatastore string, onProgress func(cur, total int, stage string)) (*SyncResult, error) {
	report := func(cur, total int, stage string) {
		if onProgress != nil {
			onProgress(cur, total, stage)
		}
	}
	report(0, 0, "listing remote snapshots")

	// One pull per datastore at a time: two would heal the same snapshot.
	defer lockPull(localPath)()

	// Pulled chunks are sealed with this datastore's own key and its manifests
	// signed with it, exactly like a backup made here (EBS-216). A datastore
	// without a key gets one only when a snapshot is actually pulled, so a run
	// that pulls nothing never stops a later restore from the cloud with the
	// owner's own recovery key.
	cs := bkp.NewChunkStore(localPath)
	var mk chunkfmt.MasterKey
	localFP := ""
	haveKey := false
	useKey := func(k chunkfmt.MasterKey) {
		mk, localFP, haveKey = k, chunkfmt.KeyFingerprint(k.HMACKey()), true
		cs.SetEncryptionKey(k.EncryptionKey())
	}
	if chunkfmt.MasterKeyExists(localPath) {
		k, err := chunkfmt.LoadMasterKey(localPath)
		if err != nil {
			return nil, fmt.Errorf("load datastore key: %w", err)
		}
		useKey(k)
	}
	ensureKey := func() error {
		if haveKey {
			return nil
		}
		if !cs.IsInitialized() {
			if err := cs.Init(); err != nil {
				return fmt.Errorf("init local chunk store: %w", err)
			}
		}
		k, err := chunkfmt.LoadOrCreateMasterKey(localPath)
		if err != nil {
			return fmt.Errorf("load datastore key: %w", err)
		}
		useKey(k)
		return nil
	}

	groups, err := puller.ListGroups(remoteDatastore)
	if err != nil {
		return nil, fmt.Errorf("list remote groups: %w", err)
	}

	result := &SyncResult{}
	// Build the work list (group, timestamp) so progress is determinate.
	type snap struct{ typ, id, ts string }
	var work []snap
	for _, g := range groups {
		// Names come from the remote and become local paths, and a healed
		// snapshot's old folder is deleted: refuse anything that is not a
		// plain backup type, id and time.
		if !validBackupType(g.BackupType) || !validName(g.BackupID) {
			result.Errors = append(result.Errors, fmt.Sprintf("refused remote group %q/%q: not a valid backup name", g.BackupType, g.BackupID))
			continue
		}
		timestamps, err := puller.ListSnapshots(remoteDatastore, g.BackupType, g.BackupID)
		if err != nil {
			return nil, fmt.Errorf("list snapshots for %s/%s: %w", g.BackupType, g.BackupID, err)
		}
		for _, ts := range timestamps {
			if _, err := time.Parse(time.RFC3339, ts); err != nil || !validName(ts) {
				result.Errors = append(result.Errors, fmt.Sprintf("refused remote snapshot %s/%s %q: not a valid backup time", g.BackupType, g.BackupID, ts))
				continue
			}
			work = append(work, snap{g.BackupType, g.BackupID, ts})
		}
	}

	// Chunks already checked this run, so a chunk shared by many snapshots is
	// read and checked once.
	checked := map[string]bool{}
	total := len(work)
	report(0, total, "syncing snapshots")
	for i, s := range work {
		stage := fmt.Sprintf("%s/%s @ %s", s.typ, s.id, s.ts)
		localSnapDir := filepath.Join(localPath, s.typ, s.id, s.ts)
		// A snapshot already here is skipped, unless it was pulled before
		// EBS-216 and so still carries the other server's key: that copy is
		// unreadable here and is pulled again, replacing it. pullSnapshot only
		// replaces it if the remote's copy carries that same key, which proves
		// the copy here came from this remote.
		heal := false
		if m, _, err := chunkfmt.StreamManifest(localSnapDir, nil); err == nil {
			if m.KeyFingerprint == "" || m.KeyFingerprint == localFP {
				result.SnapshotsSkipped++
				report(i+1, total, stage)
				continue
			}
			heal = true
		} else if _, serr := os.Lstat(localSnapDir); serr == nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: a snapshot is already here but its manifest cannot be read; left as it is", stage))
			report(i+1, total, stage)
			continue
		}
		key := func() (chunkfmt.MasterKey, error) {
			if err := ensureKey(); err != nil {
				return chunkfmt.MasterKey{}, err
			}
			return mk, nil
		}
		if err := pullSnapshot(localPath, cs, key, puller, remoteDatastore, s.typ, s.id, s.ts, heal, checked, result); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", stage, err))
		} else {
			result.SnapshotsPulled++
		}
		report(i+1, total, stage)
	}
	return result, nil
}

// pullSnapshot downloads one snapshot into a temp dir, verifies each file
// against the manifest, pulls any missing chunks, then atomically moves the
// snapshot into place. On any error the temp dir is removed.
func pullSnapshot(localPath string, cs *bkp.ChunkStore, key func() (chunkfmt.MasterKey, error), puller RemotePuller, remoteDatastore, typ, id, ts string, heal bool, checked map[string]bool, result *SyncResult) error {
	groupDir := filepath.Join(localPath, typ, id)
	finalDir := filepath.Join(localPath, typ, id, ts)
	// Nothing on the way to the snapshot may be a link: a link would let a
	// pull, or a heal's delete, reach outside the datastore. Checked before
	// any folder is made and again after.
	noLinks := func() error {
		for _, p := range []string{filepath.Join(localPath, typ), groupDir, filepath.Join(groupDir, ts)} {
			if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s is a link; refusing to write through it", p)
			}
		}
		return nil
	}
	if err := noLinks(); err != nil {
		return err
	}
	if err := os.MkdirAll(groupDir, 0o755); err != nil {
		return err
	}
	if err := noLinks(); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(groupDir, ".synctmp-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(tmpDir)
		}
	}()

	var (
		oldHash [32]byte
		oldSig  string
	)
	if heal {
		var herr error
		oldSig, oldHash, herr = hashLocalManifest(finalDir)
		if herr != nil {
			return fmt.Errorf("read local manifest: %w", herr)
		}
		if oldSig == "" {
			return fmt.Errorf("the copy here was not pulled from this remote (it is not the remote's signed copy); left as it is")
		}
	}

	downloadOne := func(f chunkfmt.ManifestFile, sp streamingPuller) error {
		base := filepath.Base(f.Filename)
		if base == "index.json" || base == "." || base == ".." || base == "" {
			return fmt.Errorf("invalid snapshot filename %q", f.Filename)
		}
		// The pulled manifest is signed here, so every file it lists must have
		// been checked against the remote's checksum, the indexes that name the
		// chunks above all.
		if f.CSum == "" {
			return fmt.Errorf("the remote lists %s without a checksum", f.Filename)
		}
		destPath := filepath.Join(tmpDir, base)
		if sp != nil {
			outF, cerr := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
			if cerr != nil {
				return cerr
			}
			h := sha256.New()
			_, gerr := sp.GetFileTo(remoteDatastore, typ, id, ts, f.Filename, io.MultiWriter(outF, h))
			closeErr := outF.Close()
			if gerr != nil {
				return fmt.Errorf("download %s: %w", f.Filename, gerr)
			}
			if closeErr != nil {
				return closeErr
			}
			if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, f.CSum) {
				return fmt.Errorf("checksum mismatch on %s", f.Filename)
			}
			return nil
		}
		data, gerr := puller.GetFile(remoteDatastore, typ, id, ts, f.Filename)
		if gerr != nil {
			return fmt.Errorf("download %s: %w", f.Filename, gerr)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, f.CSum) {
			return fmt.Errorf("checksum mismatch on %s", f.Filename)
		}
		return os.WriteFile(destPath, data, 0o644)
	}

	var manifest *chunkfmt.Manifest
	if sp, ok := puller.(streamingPuller); ok {
		if heal {
			// Verify the remote's signed manifest matches local index.json byte
			// for byte before downloading any snapshot files.
			fh := sha256.New()
			var fCount int64
			rm, rerr := sp.StreamManifest(remoteDatastore, typ, id, ts, func(mf chunkfmt.ManifestFile) error {
				hashManifestFile(fh, mf)
				fCount++
				return nil
			})
			if rerr != nil {
				return fmt.Errorf("fetch manifest: %w", rerr)
			}
			remoteHash := finishManifestHash(rm, rm.Files != nil, fh, fCount)
			if remoteHash != oldHash {
				return fmt.Errorf("the copy here was not pulled from this remote (it is not the remote's signed copy); left as it is")
			}
		}
		var sawSealedName string
		manifest, err = sp.StreamManifest(remoteDatastore, typ, id, ts, func(f chunkfmt.ManifestFile) error {
			base := filepath.Base(f.Filename)
			if chunkfmt.IsSealedLayoutName(base) && sawSealedName == "" {
				sawSealedName = f.Filename
			}
			return downloadOne(f, sp)
		})
		if err != nil {
			return fmt.Errorf("fetch manifest: %w", err)
		}
		if manifest.PathFormat != 0 && manifest.PathFormat != chunkfmt.PathFormatEscaped && !chunkfmt.IsSealedPathFormat(manifest.PathFormat) {
			return fmt.Errorf("unsupported snapshot path format %d", manifest.PathFormat)
		}
		if !chunkfmt.IsSealedPathFormat(manifest.PathFormat) && sawSealedName != "" {
			return fmt.Errorf("unsealed snapshot contains sealed filename %q", sawSealedName)
		}
	} else {
		manifest, err = puller.GetManifest(remoteDatastore, typ, id, ts)
		if err != nil {
			return fmt.Errorf("fetch manifest: %w", err)
		}
		// A copy is replaced only if it is the remote's own manifest, byte for
		// byte signed the same: that is what a pull before EBS-216 left here.
		if heal {
			fh := sha256.New()
			for _, mf := range manifest.Files {
				hashManifestFile(fh, mf)
			}
			remoteHash := finishManifestHash(manifest, manifest.Files != nil, fh, int64(len(manifest.Files)))
			if remoteHash != oldHash {
				return fmt.Errorf("the copy here was not pulled from this remote (it is not the remote's signed copy); left as it is")
			}
		}
		if manifest.PathFormat != 0 && manifest.PathFormat != chunkfmt.PathFormatEscaped && !chunkfmt.IsSealedPathFormat(manifest.PathFormat) {
			return fmt.Errorf("unsupported snapshot path format %d", manifest.PathFormat)
		}
		for _, f := range manifest.Files {
			base := filepath.Base(f.Filename)
			if !chunkfmt.IsSealedPathFormat(manifest.PathFormat) && chunkfmt.IsSealedLayoutName(base) {
				return fmt.Errorf("unsealed snapshot contains sealed filename %q", f.Filename)
			}
			if err := downloadOne(f, nil); err != nil {
				return err
			}
		}
	}

	if chunkfmt.IsSealedPathFormat(manifest.PathFormat) {
		if err := session.ValidateSealedDirForFormat(tmpDir, manifest.PathFormat); err != nil {
			return fmt.Errorf("invalid sealed snapshot layout: %w", err)
		}
	}

	// The datastore's key is made, if it has none, only now: the remote's
	// manifest and files have been checked, and chunks are about to be stored.
	mk, err := key()
	if err != nil {
		return err
	}

	// Pull every referenced chunk that isn't already in the local store. The
	// remote serves each chunk's plain contents, checked against its digest;
	// PutChunk checks them again and seals them with this datastore's key. A
	// snapshot being healed also replaces any local chunk this datastore
	// cannot read (one an earlier pull copied sealed with the other key).
	snapSeen := map[[32]byte]struct{}{}
	var uniqueChunks int64
	if err := bkp.StreamSnapshotDigests(tmpDir, func(dig string) error {
		var keyBytes [32]byte
		if b, derr := hex.DecodeString(dig); derr == nil && len(b) == 32 {
			copy(keyBytes[:], b)
		}
		if _, dup := snapSeen[keyBytes]; dup {
			return nil
		}
		snapSeen[keyBytes] = struct{}{}
		uniqueChunks++
		if checked[dig] {
			result.ChunksSkipped++
			return nil
		}
		// A chunk already here is reused only if it opens with this
		// datastore's key, the one form every reader here uses. Anything else
		// (another server's sealing, or an unencrypted chunk from before
		// at-rest encryption, which verify still accepts for older backups) is
		// replaced with a sealed copy.
		present := cs.HasChunk(dig)
		if present {
			if _, err := cs.GetChunkVerified(dig); err == nil {
				checked[dig] = true
				result.ChunksSkipped++
				return nil
			}
		}
		// The replacement is downloaded and checked before anything here is
		// removed.
		data, err := puller.GetChunk(remoteDatastore, dig)
		if err != nil {
			return fmt.Errorf("download chunk %s: %w", dig[:12], err)
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != dig {
			return fmt.Errorf("chunk %s: the remote sent the wrong contents", dig[:12])
		}
		// Replaced in one rename, so the old copy stays until the new one is
		// complete on disk.
		if err := cs.ReplaceChunk(dig, data); err != nil {
			return fmt.Errorf("store chunk %s: %w", dig[:12], err)
		}
		if _, err := cs.GetChunkVerified(dig); err != nil {
			return fmt.Errorf("chunk %s did not read back after storing: %w", dig[:12], err)
		}
		checked[dig] = true
		result.ChunksPulled++
		return nil
	}); err != nil {
		return err
	}

	// The manifest is rebuilt from the files just checked and signed with this
	// datastore's key in a single streaming pass, so verify and a restore with
	// this datastore's recovery key accept it.
	hmacKey := mk.HMACKey()
	local := &chunkfmt.Manifest{
		BackupType: typ,
		BackupID:   id,
		BackupTime: manifest.BackupTime,
		ChunkCount: uniqueChunks,
		CreatedAt:  time.Now().UTC(),
		Encrypted:  true,
		PathFormat: manifest.PathFormat,
	}
	if _, err := chunkfmt.StreamBuildSignWriteManifest(tmpDir, local, &hmacKey, false, nil); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}

	// Atomic publish.
	// A healed snapshot's old copy is moved aside, the new one put in its
	// place, and only then the old one deleted: a failure in between never
	// leaves neither.
	// Counted before the first rename, so a publish that fails part-way still
	// tells the next cleanup to look (EBS-189).
	bkp.MarkChanged(localPath)
	if heal {
		// The copy here is the remote's own manifest byte for byte, and every
		// file just downloaded was checked against that manifest, so each file
		// is replaced by an identical one and the re-signed manifest goes in
		// last. The snapshot's folder and its manifest are never absent, so no
		// upload can claim the name meanwhile, and a reader sees either the old
		// manifest or the new one over the same files.
		d, err := os.Open(tmpDir)
		if err != nil {
			return err
		}
		for {
			entries, rerr := d.ReadDir(4096)
			for _, e := range entries {
				if e.Name() == "index.json" {
					continue
				}
				if err := os.Rename(filepath.Join(tmpDir, e.Name()), filepath.Join(finalDir, e.Name())); err != nil {
					d.Close()
					return fmt.Errorf("replace %s: %w", e.Name(), err)
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				d.Close()
				return rerr
			}
		}
		d.Close()
		if err := os.Rename(filepath.Join(tmpDir, "index.json"), filepath.Join(finalDir, "index.json")); err != nil {
			return fmt.Errorf("replace the manifest: %w", err)
		}
		committed = true
		os.Remove(tmpDir)
		// Again now it is in place: a verify that listed the datastore
		// between the first mark and here did not see this backup.
		bkp.MarkChanged(localPath)
		bkp.NoteSnapshotPublished(localPath, finalDir)
		return nil
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return fmt.Errorf("publish snapshot: %w", err)
	}
	committed = true
	bkp.MarkChanged(localPath)
	bkp.NoteSnapshotPublished(localPath, finalDir)
	return nil
}

// digestsFromDir reads every .fidx/.didx in dir and returns the hex digests of
// the chunks they reference, streaming each index file in O(1) RAM.
func digestsFromDir(dir string) ([]string, error) {
	return bkp.SnapshotDigests(dir)
}

// FailedSnapshots turns the per-snapshot errors an engine reports alongside a
// nil error into one error, so a run that lost snapshots is not shown as done.
func FailedSnapshots(errs []string) error {
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%d snapshot(s) failed: %s", len(errs), strings.Join(errs, "; "))
}

// validBackupType accepts the backup types a datastore holds.
func validBackupType(t string) bool { return t == "vm" || t == "ct" || t == "host" }

// validName accepts one path component made of the characters backup ids and
// RFC 3339 times use, never "." or "..".
func validName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 255 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-' || c == '_' || c == '.' || c == ':' || c == '+':
		default:
			return false
		}
	}
	return true
}

var (
	pullLocksMu sync.Mutex
	pullLocks   = map[string]*sync.Mutex{}
)

// lockPull serializes pulls into one datastore and returns the unlock.
func lockPull(localPath string) func() {
	key := filepath.Clean(localPath)
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	pullLocksMu.Lock()
	m := pullLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		pullLocks[key] = m
	}
	pullLocksMu.Unlock()
	m.Lock()
	return m.Unlock
}

func hashString(h hash.Hash, s string) {
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(s)))
	h.Write(lenBuf[:])
	h.Write([]byte(s))
}

func hashInt64(h hash.Hash, v int64) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(v))
	h.Write(buf[:])
}

func hashManifestFile(h hash.Hash, mf chunkfmt.ManifestFile) {
	hashString(h, mf.Filename)
	hashInt64(h, mf.Size)
	hashString(h, mf.CSum)
}

func finishManifestHash(m *chunkfmt.Manifest, filesNonNull bool, filesHash hash.Hash, fileCount int64) [32]byte {
	h := sha256.New()
	hashString(h, m.BackupType)
	hashString(h, m.BackupID)
	hashString(h, m.BackupTime.UTC().Format(time.RFC3339Nano))
	if filesNonNull {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	hashInt64(h, fileCount)
	h.Write(filesHash.Sum(nil))
	hashInt64(h, m.ChunkCount)
	hashInt64(h, m.TotalSize)
	hashString(h, m.CreatedAt.UTC().Format(time.RFC3339Nano))
	hashString(h, m.Signature)
	hashString(h, m.KeyFingerprint)
	if m.Encrypted {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	hashInt64(h, int64(m.PathFormat))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashLocalManifest(snapDir string) (string, [32]byte, error) {
	fh := sha256.New()
	var count int64
	m, filesNonNull, err := chunkfmt.StreamManifest(snapDir, func(mf chunkfmt.ManifestFile) error {
		hashManifestFile(fh, mf)
		count++
		return nil
	})
	if err != nil {
		return "", [32]byte{}, err
	}
	return m.Signature, finishManifestHash(m, filesNonNull, fh, count), nil
}
