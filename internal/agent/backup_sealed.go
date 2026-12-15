package agent

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// sealedAvgChunkSize picks a power-of-two Buzhash average (512 KiB) whose
// maximum chunk size (4x = 2 MiB) stays well below chunkfmt.MaxSealedPiecePlaintext
// (4 MiB - 64 KiB). The stream emitter also hard-caps every piece at
// MaxSealedPiecePlaintext so no piece can ever exceed it.
const sealedAvgChunkSize = 512 << 10

// maxSealedEntries is a package variable so tests can exercise the entry cap
// without creating a million files on disk.
var maxSealedEntries = 1_000_000

// Package seams so tests can exercise Docker-streamed volumes without Docker.
var (
	collectVolumeFn              = collectVolume
	streamVolumeWithLinkReaderFn = streamVolumeWithLinkReader
)

func maxSealedSourceBytes() int64 {
	if maxSealedArchivePieces <= 0 {
		return 0
	}
	const avg = int64(sealedAvgChunkSize)
	if int64(maxSealedArchivePieces) > math.MaxInt64/avg {
		return math.MaxInt64
	}
	return int64(maxSealedArchivePieces) * avg
}

func sealedTooLargeErr() error {
	return usageErr("this source is larger than one sealed backup can hold (about 1 TB); split it into several backups with their own -id")
}

// sealedBudgetWriter counts every plaintext byte fed into the sealed piece
// stream (both walked files and Docker-streamed volumes) and stops immediately
// once the backup's byte budget is passed.
type sealedBudgetWriter struct {
	dst     io.Writer
	written int64
	limit   int64
}

func (w *sealedBudgetWriter) Write(p []byte) (int, error) {
	rem := w.limit - w.written
	if int64(len(p)) > rem {
		return 0, sealedTooLargeErr()
	}
	n, err := w.dst.Write(p)
	w.written += int64(n)
	return n, err
}

func backupSealed(cfg Config, id string, logf func(string, ...interface{})) (*BackupResult, error) {
	// Pre-flight checks run before hooks or any network request so a missing
	// setup, wrong password, or oversized source never contacts the server.
	settings, err := loadProvenSealSettings(cfg)
	if err != nil {
		return nil, err
	}
	pw, err := loadSealPassword(cfg)
	if err != nil {
		return nil, wrapUsageErr(err)
	}
	key, err := chunkfmt.DeriveSealKey(pw, settings.Salt, settings.Iterations)
	if err != nil {
		return nil, wrapUsageErr(err)
	}
	if subtle.ConstantTimeCompare([]byte(key.Fingerprint()), []byte(settings.KeyFingerprint)) != 1 {
		return nil, usageErr("this is not the password sealing was set up with")
	}

	if err := runHooks("pre", cfg.PreHooks, logf); err != nil {
		return nil, err
	}

	// Resolve sources, snapshot if requested, and walk before opening a session
	// so entry-cap refusals and source errors send nothing to the server.
	sources := resolveSources(cfg.Paths)
	snap, err := newSnapshot(cfg.Snapshot, readPaths(sources), logf)
	if err != nil {
		return nil, err
	}
	defer snap.cleanup()

	rec := &metaRecorder{maxEntries: maxSealedEntries}
	files, skipped, err := collectSources(sources, rec)
	if err != nil {
		return nil, err
	}

	var streamed []string
	for _, vol := range cfg.Volumes {
		vfiles, vskipped, verr := collectVolumeFn(vol, rec)
		if errors.Is(verr, errVolumeNotReadable) {
			streamed = append(streamed, vol)
			continue
		}
		if verr != nil {
			return nil, verr
		}
		files = append(files, vfiles...)
		skipped += vskipped
		logf("docker volume %s: %d files", vol, len(vfiles))
	}
	if rec.conflict != nil {
		return nil, rec.conflict
	}
	if err := checkIndexNames(files); err != nil {
		return nil, err
	}
	if rec.limitErr != nil {
		return nil, rec.limitErr
	}
	if len(files)+len(rec.entries) > maxSealedEntries || len(files) > maxSealedArchiveFiles {
		return nil, usageErr("source has more than %d entries; split this into several backups with their own -id", maxSealedEntries)
	}
	maxBytes := maxSealedSourceBytes()
	var plannedBytes int64
	for _, f := range files {
		if f.size <= 0 {
			continue
		}
		var ok bool
		plannedBytes, ok = addInt64Checked(plannedBytes, f.size)
		if !ok || plannedBytes > maxBytes {
			return nil, sealedTooLargeErr()
		}
	}

	client := newBackupClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z07:00")
	sessionID, err := client.CreateSession(cfg.Datastore, "host", id, ts, chunkfmt.PathFormatSealed)
	if err != nil {
		return nil, fmt.Errorf("open backup session: %w", err)
	}

	result := &BackupResult{BackupID: id, Timestamp: ts, Skipped: skipped}
	committed := false
	defer func() {
		if !committed {
			_ = client.CancelSession(sessionID)
		}
	}()

	roots := map[string]*os.Root{}
	defer func() {
		for _, r := range roots {
			r.Close()
		}
	}()

	stream := startSealedPieceStream(client, sessionID, key)
	budgetWriter := &sealedBudgetWriter{dst: stream.pw, limit: maxBytes}
	var archiveFiles []sealedFile
	copyBuf := make([]byte, 32*1024)

	feedErr := func() error {
		for _, f := range files {
			fh, oerr := openSourceFile(f, snap, roots)
			if errors.Is(oerr, errNotAFile) {
				result.Skipped++
				logf("skipped %s: it is no longer a regular file", displayPath(f))
				continue
			}
			if oerr != nil {
				return fmt.Errorf("back up %s: %w", f.rel, oerr)
			}
			sf, ferr := feedOpenFileSealed(fh, f.rel, rec, budgetWriter, copyBuf)
			fh.Close()
			if ferr != nil {
				if errors.Is(ferr, ErrUsage) {
					return ferr
				}
				return fmt.Errorf("back up %s: %w", f.rel, ferr)
			}
			archiveFiles = append(archiveFiles, sf)
			result.BytesRead += sf.Size
			result.Files++
		}

		if len(streamed) > 0 {
			names := make(map[string]string, len(files))
			for _, f := range files {
				names[encodeIndexName(f.rel)] = displayPath(f)
			}
			for _, vol := range streamed {
				seenVolFiles := map[string]bool{}
				n, vskipped, verr := streamVolumeWithLinkReaderFn(vol, rec, func(rel string, r io.Reader, linkTo string, openLink func(string) (io.ReadCloser, error)) error {
					name := encodeIndexName(rel)
					if prev, dup := names[name]; dup {
						return fmt.Errorf("%s and %s would both be stored as %s; back them up in separate runs or with different -id", prev, rel, rel)
					}
					names[name] = rel
					if rec.limitErr != nil {
						return rec.limitErr
					}
					if len(rec.entries)+1 > maxSealedEntries || len(archiveFiles)+1 > maxSealedArchiveFiles {
						return usageErr("source has more than %d entries; split this into several backups with their own -id", maxSealedEntries)
					}
					srcReader := r
					var closer io.Closer
					if linkTo != "" {
						if linkTo == rel || !seenVolFiles[linkTo] {
							return fmt.Errorf("back up %s: it is a hard link to %s, which was not in the stream before it", rel, linkTo)
						}
						rc, lerr := openLink(linkTo)
						if lerr != nil {
							return fmt.Errorf("back up %s: %w", rel, lerr)
						}
						srcReader = rc
						closer = rc
					}
					sf, serr := feedReaderSealed(srcReader, rel, budgetWriter, copyBuf)
					if closer != nil {
						cerr := closer.Close()
						if serr == nil {
							serr = cerr
						}
					}
					if serr != nil {
						if errors.Is(serr, ErrUsage) {
							return serr
						}
						return fmt.Errorf("back up %s: %w", rel, serr)
					}
					if linkTo == "" {
						seenVolFiles[rel] = true
					}
					archiveFiles = append(archiveFiles, sf)
					result.BytesRead += sf.Size
					result.Files++
					return nil
				})
				if verr != nil {
					return verr
				}
				result.Skipped += vskipped
				rec.noAttrs = append(rec.noAttrs, "volume/"+vol)
				logf("docker volume %s: %d files, read through Docker (Docker does not pass on extended attributes or access lists, so they are not kept for this volume; run the agent as root so it can read the volume directly)", vol, n)
			}
		}
		return nil
	}()

	streamErr := stream.finish(feedErr)
	if streamErr != nil {
		return nil, streamErr
	}
	if feedErr != nil {
		return nil, feedErr
	}

	result.ChunksTotal = stream.chunksTotal
	result.ChunksPushed = stream.chunksPushed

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
	if result.Files == 0 && rec.links == 0 && rec.dirs == 0 {
		return nil, fmt.Errorf("nothing was backed up: every item found was skipped")
	}
	if rec.conflict != nil {
		return nil, rec.conflict
	}
	if rec.limitErr != nil {
		return nil, rec.limitErr
	}
	if len(rec.entries) > maxSealedEntries || len(archiveFiles) > maxSealedArchiveFiles {
		return nil, usageErr("source has more than %d entries; split this into several backups with their own -id", maxSealedEntries)
	}

	rec.settleHardLinks()
	archive := &sealedArchive{
		Version:    sealedArchiveVersion,
		GOOS:       runtime.GOOS,
		BackupType: "host",
		BackupID:   id,
		BackupTime: ts,
		Pieces:     stream.archivePieces,
		Files:      archiveFiles,
		Meta: sealedMeta{
			Header:  metaHeader{V: metaVersion, OS: runtime.GOOS, NoAttrs: rec.noAttrs, Machine: machineID()},
			Entries: rec.entries,
		},
	}
	archiveJSON, err := encodeSealedArchive(archive)
	if err != nil {
		return nil, fmt.Errorf("encode sealed archive: %w", err)
	}
	headerBytes, archiveParts, err := chunkfmt.SealArchive(key, settings.Salt, settings.Iterations, archiveJSON)
	if err != nil {
		return nil, fmt.Errorf("seal archive: %w", err)
	}
	for i, part := range archiveParts {
		if err := client.UploadFile(sessionID, "blob", chunkfmt.SealArchivePartName(i+1), part); err != nil {
			return nil, fmt.Errorf("upload sealed archive part %d: %w", i+1, err)
		}
	}
	if err := client.UploadFile(sessionID, "blob", chunkfmt.SealHeaderFile, headerBytes); err != nil {
		return nil, fmt.Errorf("upload sealed header: %w", err)
	}
	pieceIndex, err := buildSealedPieceIndex(stream.pieceSealedSizes)
	if err != nil {
		return nil, fmt.Errorf("encode sealed piece list: %w", err)
	}
	if err := client.UploadFile(sessionID, "dynamic-index", chunkfmt.SealIndexFile, pieceIndex); err != nil {
		return nil, fmt.Errorf("upload sealed piece list: %w", err)
	}

	result.Links, result.Folders = rec.links, rec.dirs
	logSealedMetaSummary(rec, logf)

	if err := client.FinishSession(sessionID); err != nil {
		return nil, fmt.Errorf("finish session: %w", err)
	}
	committed = true

	if err := runHooks("post", cfg.PostHooks, logf); err != nil {
		return result, err
	}
	logf("sealed backup %s @ %s complete: %d files, %d/%d chunks uploaded, %d bytes",
		id, ts, result.Files, result.ChunksPushed, result.ChunksTotal, result.BytesRead)
	return result, nil
}

func feedOpenFileSealed(fh *os.File, rel string, rec *metaRecorder, dst io.Writer, buf []byte) (sealedFile, error) {
	fi, err := fh.Stat()
	if err != nil {
		return sealedFile{}, err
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
	sf, sum, err := feedReaderWithSum(fh, rel, dst, buf)
	if err != nil {
		return sealedFile{}, err
	}
	if fid, links, ok := fileIdentity(fh); ok {
		rec.noteHardLinkSum(rel, fid, links, sum)
	}
	rec.add(e)
	return sf, nil
}

func feedReaderSealed(r io.Reader, rel string, dst io.Writer, buf []byte) (sealedFile, error) {
	sf, _, err := feedReaderWithSum(r, rel, dst, buf)
	return sf, err
}

func feedReaderWithSum(r io.Reader, rel string, dst io.Writer, buf []byte) (sealedFile, [32]byte, error) {
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(dst, h), r, buf)
	if err != nil {
		return sealedFile{}, [32]byte{}, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sealedFile{
		Path:   rel,
		Size:   n,
		SHA256: hex.EncodeToString(sum[:]),
	}, sum, nil
}

func logSealedMetaSummary(rec *metaRecorder, logf func(string, ...interface{})) {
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
}

// sealedKeepaliveInterval controls how often a sealed backup stream contacts
// the server while reading repeated pieces so the upload session does not hit
// its idle timeout. Shortened in tests.
var sealedKeepaliveInterval = 5 * time.Minute

type sealedPieceStream struct {
	pr               *io.PipeReader
	pw               *io.PipeWriter
	done             chan error
	client           *client
	sessionID        string
	key              chunkfmt.SealKey
	archivePieces    []sealedPiece
	pieceSealedSizes map[string]uint64
	knownIDs         map[string]bool
	batchIDs         []string
	batchBlobs       [][]byte
	batchQueued      map[string]bool
	batchBytes       int
	chunksTotal      int
	chunksPushed     int
	lastContact      time.Time
}

func startSealedPieceStream(c *client, sessionID string, key chunkfmt.SealKey) *sealedPieceStream {
	pr, pw := io.Pipe()
	s := &sealedPieceStream{
		pr:               pr,
		pw:               pw,
		done:             make(chan error, 1),
		client:           c,
		sessionID:        sessionID,
		key:              key,
		pieceSealedSizes: map[string]uint64{},
		knownIDs:         map[string]bool{},
		batchQueued:      map[string]bool{},
		lastContact:      time.Now(),
	}
	go s.run()
	return s
}

func (s *sealedPieceStream) run() {
	err := chunkfmt.NewChunker(sealedAvgChunkSize).ScanStream(s.pr, func(_ chunkfmt.ChunkInfo, data []byte) error {
		// Defensive hard-cap at MaxSealedPiecePlaintext in addition to the
		// smaller chunker average.
		for len(data) > 0 {
			n := len(data)
			if n > chunkfmt.MaxSealedPiecePlaintext {
				n = chunkfmt.MaxSealedPiecePlaintext
			}
			if perr := s.emitPiece(data[:n]); perr != nil {
				return perr
			}
			data = data[n:]
		}
		return nil
	})
	if err == nil {
		err = s.flush()
	}
	if err != nil {
		_ = s.pr.CloseWithError(err)
	} else {
		_ = s.pr.Close()
	}
	s.done <- err
}

func (s *sealedPieceStream) emitPiece(plain []byte) error {
	if len(s.archivePieces) >= maxSealedArchivePieces {
		return sealedTooLargeErr()
	}
	id, sealed, err := chunkfmt.SealPiece(s.key, plain)
	if err != nil {
		return fmt.Errorf("seal piece: %w", err)
	}
	s.archivePieces = append(s.archivePieces, sealedPiece{
		ID:   id,
		Size: int64(len(plain)),
	})
	s.pieceSealedSizes[id] = uint64(len(sealed))
	s.chunksTotal++

	if !s.knownIDs[id] && !s.batchQueued[id] {
		s.batchQueued[id] = true
		s.batchIDs = append(s.batchIDs, id)
		s.batchBlobs = append(s.batchBlobs, sealed)
		s.batchBytes += len(sealed)
		if s.batchBytes >= uploadBatchBytes {
			return s.flush()
		}
	}
	if s.client != nil && sealedKeepaliveInterval > 0 {
		if s.lastContact.IsZero() {
			s.lastContact = time.Now()
		} else if time.Since(s.lastContact) >= sealedKeepaliveInterval {
			if len(s.batchIDs) > 0 {
				return s.flush()
			}
			missing, err := s.client.CheckChunks(s.sessionID, []string{id})
			if err != nil {
				return err
			}
			if len(missing) > 0 {
				if err := s.client.UploadChunkPlain(s.sessionID, id, sealed); err != nil {
					return err
				}
				s.chunksPushed++
			}
			s.lastContact = time.Now()
		}
	}
	return nil
}

func (s *sealedPieceStream) flush() error {
	if len(s.batchIDs) == 0 {
		return nil
	}
	missing, err := s.client.CheckChunks(s.sessionID, s.batchIDs)
	if err != nil {
		return err
	}
	s.lastContact = time.Now()
	missingSet := make(map[string]bool, len(missing))
	for _, m := range missing {
		missingSet[m] = true
	}
	for i, id := range s.batchIDs {
		if missingSet[id] {
			if err := s.client.UploadChunkPlain(s.sessionID, id, s.batchBlobs[i]); err != nil {
				return err
			}
			s.chunksPushed++
			delete(missingSet, id)
		}
		s.knownIDs[id] = true
	}
	s.batchIDs = s.batchIDs[:0]
	s.batchBlobs = s.batchBlobs[:0]
	clear(s.batchQueued)
	s.batchBytes = 0
	return nil
}

func (s *sealedPieceStream) finish(feedErr error) error {
	if feedErr != nil {
		_ = s.pw.CloseWithError(feedErr)
	} else {
		_ = s.pw.Close()
	}
	return <-s.done
}

func buildSealedPieceIndex(sealedSizes map[string]uint64) ([]byte, error) {
	if len(sealedSizes) == 0 {
		return encodeDynamicIndex(nil)
	}
	ids := make([]string, 0, len(sealedSizes))
	for id := range sealedSizes {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	entries := make([]chunkfmt.DynamicEntry, 0, len(ids))
	var end uint64
	for _, id := range ids {
		raw, err := hex.DecodeString(id)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("invalid piece id %q", id)
		}
		var dig [32]byte
		copy(dig[:], raw)
		end += sealedSizes[id]
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: end, Digest: dig})
	}
	return encodeDynamicIndex(entries)
}
