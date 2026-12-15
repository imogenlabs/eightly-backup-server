package agent

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// sealedAvgChunkSize picks a power-of-two Buzhash average (512 KiB) whose
// maximum chunk size (4x = 2 MiB) stays well below chunkfmt.MaxSealedPiecePlaintext
// (4 MiB - 64 KiB). The stream emitter also hard-caps every piece at
// MaxSealedPiecePlaintext so no piece can ever exceed it.
const sealedAvgChunkSize = 512 << 10

// maxKnownSealedIDs bounds the in-memory dedup hint cache so peak RAM stays
// fixed regardless of total pieces in a backup. The server's CheckChunks RPC
// remains authoritative for deduplication beyond this working set.
const maxKnownSealedIDs = 65_536

// Deprecated: retained unused only so untouched legacy cap tests compile.
// EBS-248 removes all fixed limits on total entries per sealed backup.
var maxSealedEntries = 1_000_000

// Package seams so tests can exercise Docker-streamed volumes without Docker.
var (
	collectVolumeFn              = collectVolume
	streamVolumeWithLinkReaderFn = streamVolumeWithLinkReader
)

func backupSealed(cfg Config, id string, logf func(string, ...interface{})) (*BackupResult, error) {
	// Pre-flight checks run before hooks or any network request so a missing
	// setup, wrong password, or missing source never contacts the server.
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

	// Verify configured paths exist before opening a session.
	sources := resolveSources(cfg.Paths)
	for _, s := range sources {
		if _, err := os.Stat(s.read); err != nil {
			return nil, err
		}
	}

	snap, err := newSnapshot(cfg.Snapshot, readPaths(sources), logf)
	if err != nil {
		return nil, err
	}
	defer snap.cleanup()

	spill, err := newSealedBackupSpill()
	if err != nil {
		return nil, err
	}
	defer spill.Close()

	client := newBackupClient(cfg.Host, cfg.Port, cfg.Token, cfg.Fingerprint, cfg.AllowPrivate)
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z07:00")
	sessionID, err := client.CreateSession(cfg.Datastore, "host", id, ts, chunkfmt.PathFormatSealedStream)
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

	roots := map[string]*os.Root{}
	defer func() {
		for _, r := range roots {
			r.Close()
		}
	}()

	stream := startSealedPieceStreamWithSpill(client, sessionID, key, spill)
	copyBuf := make([]byte, 32*1024)

	// rec holds only lightweight counters and per-volume noAttrs; all file,
	// metadata, and hard-link records spill straight to disk in spill.
	rec := &metaRecorder{}
	spillMeta := func(e metaEntry) error {
		e.filterWinFields()
		if e.ACL != nil && (len(*e.ACL) > maxMacACL || strings.ContainsRune(*e.ACL, 0) || !utf8.ValidString(*e.ACL)) {
			e.ACL = nil
			rec.droppedAttrs++
		}
		for k := range e.Xattrs {
			if !utf8.ValidString(k) {
				delete(e.Xattrs, k)
				rec.droppedAttrs++
			}
		}
		if len(e.Xattrs) > 0 {
			names := make([]string, 0, len(e.Xattrs))
			for k := range e.Xattrs {
				names = append(names, k)
			}
			sort.Strings(names)
			size := 0
			for _, k := range names {
				size += len(k) + len(e.Xattrs[k])
				if size > maxXattrsPerItem {
					delete(e.Xattrs, k)
					rec.droppedAttrs++
				}
			}
		}
		switch e.Kind {
		case kindLink:
			rec.links++
		case kindDir:
			rec.dirs++
		}
		return spill.AddMeta(e)
	}

	feedFile := func(f fileEntry) error {
		fh, oerr := openSourceFile(f, snap, roots)
		if errors.Is(oerr, errNotAFile) {
			result.Skipped++
			logf("skipped %s: it is no longer a regular file", displayPath(f))
			return nil
		}
		if oerr != nil {
			return fmt.Errorf("back up %s: %w", f.rel, oerr)
		}
		sf, sum, entry, fid, isMultiLink, ferr := feedOpenFileSealedStream(fh, f.rel, rec, stream.pw, copyBuf)
		fh.Close()
		if ferr != nil {
			return fmt.Errorf("back up %s: %w", f.rel, ferr)
		}
		if err := spill.AddFile(sf.Path, sf.Size, sum); err != nil {
			return err
		}
		if isMultiLink {
			if err := spill.AddHardLinkMeta(entry, fid, sum); err != nil {
				return err
			}
		} else {
			if err := spillMeta(entry); err != nil {
				return err
			}
		}
		result.BytesRead += sf.Size
		result.Files++
		return nil
	}

	feedErr := func() error {
		// Stream-walk local path sources so millions of files never collect into a slice.
		// Duplicate directory records across multiple sources are deduplicated externally
		// in spill.ValidateAndDedupeDirs (O(1) RAM).
		for _, s := range sources {
			p := s.given
			info, err := os.Stat(s.read)
			if err != nil {
				return err
			}
			root := s.read
			if !info.IsDir() {
				fe := fileEntry{abs: root, rel: filepath.Base(p), root: filepath.Dir(root), inRoot: filepath.Base(root), size: info.Size()}
				if err := feedFile(fe); err != nil {
					return err
				}
				continue
			}
			prefix := sourceName(p)
			werr := filepath.Walk(root, func(curPath string, fi os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				rel, rerr := filepath.Rel(root, curPath)
				if rerr != nil {
					return rerr
				}
				name := prefix + filepath.ToSlash(rel)
				if rel == "." {
					name = strings.TrimSuffix(prefix, "/")
				}
				switch {
				case fi.IsDir():
					if name != "" {
						e := infoEntry(name, kindDir, fi)
						captureWinFolder(curPath, fi, &e, rec)
						var dropped int
						e.Xattrs, dropped = readXattrsPath(curPath)
						rec.unreadAttrs += dropped
						e.ACL, dropped = readACLPath(curPath)
						rec.unreadAttrs += dropped
						return spillMeta(e)
					}
				case fi.Mode().IsRegular():
					return feedFile(fileEntry{abs: curPath, rel: name, root: root, inRoot: rel, size: fi.Size()})
				case fi.Mode()&os.ModeSymlink != 0 && runtime.GOOS != "windows":
					target, lerr := os.Readlink(curPath)
					if lerr != nil {
						return lerr
					}
					e := infoEntry(name, kindLink, fi)
					e.Target = target
					return spillMeta(e)
				default:
					result.Skipped++
				}
				return nil
			})
			if werr != nil {
				return werr
			}
		}

		// Handle Docker volumes (direct streaming walk when accessible, streamed tar fallback).
		useDirectStream := reflect.ValueOf(collectVolumeFn).Pointer() == reflect.ValueOf(collectVolume).Pointer()
		var streamed []string
		for _, vol := range cfg.Volumes {
			vrec := &metaRecorder{onEntry: spillMeta}
			if useDirectStream {
				nFiles, vskipped, verr := streamDirectVolume(vol, vrec, feedFile)
				if errors.Is(verr, errVolumeNotReadable) {
					streamed = append(streamed, vol)
					continue
				}
				if verr != nil {
					return verr
				}
				if vrec.conflict != nil {
					return vrec.conflict
				}
				result.Skipped += vskipped
				rec.unreadAttrs += vrec.unreadAttrs
				rec.droppedAttrs += vrec.droppedAttrs
				logf("docker volume %s: %d files", vol, nFiles)
				continue
			}
			vfiles, vskipped, verr := collectVolumeFn(vol, vrec)
			if errors.Is(verr, errVolumeNotReadable) {
				streamed = append(streamed, vol)
				continue
			}
			if verr != nil {
				return verr
			}
			if vrec.conflict != nil {
				return vrec.conflict
			}
			result.Skipped += vskipped
			rec.unreadAttrs += vrec.unreadAttrs
			rec.droppedAttrs += vrec.droppedAttrs
			for _, ve := range vrec.entries {
				if err := spillMeta(ve); err != nil {
					return err
				}
			}
			for _, f := range vfiles {
				if err := feedFile(f); err != nil {
					return err
				}
			}
			logf("docker volume %s: %d files", vol, len(vfiles))
		}

		for _, vol := range streamed {
			vrec := &metaRecorder{onEntry: spillMeta}
			seenVolFiles, serr := newDiskPathSet(spill.dir)
			if serr != nil {
				return serr
			}
			n, vskipped, verr := streamVolumeWithLinkReaderFn(vol, vrec, func(rel string, r io.Reader, linkTo string, openLink func(string) (io.ReadCloser, error)) error {
				srcReader := r
				var closer io.Closer
				if linkTo != "" {
					seen, cerr := seenVolFiles.Contains(linkTo)
					if cerr != nil {
						return cerr
					}
					if linkTo == rel || !seen {
						return fmt.Errorf("back up %s: it is a hard link to %s, which was not in the stream before it", rel, linkTo)
					}
					rc, lerr := openLink(linkTo)
					if lerr != nil {
						return fmt.Errorf("back up %s: %w", rel, lerr)
					}
					srcReader = rc
					closer = rc
				}
				sf, sum, serr := feedReaderWithSum(srcReader, rel, stream.pw, copyBuf)
				if closer != nil {
					cerr := closer.Close()
					if serr == nil {
						serr = cerr
					}
				}
				if serr != nil {
					return fmt.Errorf("back up %s: %w", rel, serr)
				}
				if linkTo == "" {
					if aerr := seenVolFiles.Add(rel); aerr != nil {
						return aerr
					}
				}
				if err := spill.AddFile(sf.Path, sf.Size, sum); err != nil {
					return err
				}
				result.BytesRead += sf.Size
				result.Files++
				return nil
			})
			_ = seenVolFiles.Close()
			if verr != nil {
				return verr
			}
			if vrec.conflict != nil {
				return vrec.conflict
			}
			if len(vrec.entries) > 0 {
				vrec.settleHardLinks()
				for _, ve := range vrec.entries {
					if err := spillMeta(ve); err != nil {
						return err
					}
				}
			}
			result.Skipped += vskipped
			rec.unreadAttrs += vrec.unreadAttrs
			rec.droppedAttrs += vrec.droppedAttrs
			rec.noAttrs = append(rec.noAttrs, "volume/"+vol)
			logf("docker volume %s: %d files, read through Docker (Docker does not pass on extended attributes or access lists, so they are not kept for this volume; run the agent as root so it can read the volume directly)", vol, n)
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

	// Settle spilled hard-linked files in O(1) RAM and spill them into meta.tmp.
	if err := spill.SettleHardLinks(spillMeta); err != nil {
		return nil, err
	}

	// Verify no duplicate files/links or path conflicts and deduplicate shared
	// directory records across multiple sources in O(1) RAM.
	if err := spill.ValidateAndDedupeDirs(rec); err != nil {
		return nil, err
	}

	// Stream the archive from temp spill files through zstd + AES-256-GCM parts
	// and upload each sealed archive part as it is encrypted.
	hdr := sealedStreamHeader{
		Version:    sealedStreamVersion,
		GOOS:       runtime.GOOS,
		BackupType: "host",
		BackupID:   id,
		BackupTime: ts,
		MetaHeader: metaHeader{V: metaVersion, OS: runtime.GOOS, NoAttrs: rec.noAttrs, Machine: machineID()},
	}
	pipeR, pipeW := io.Pipe()
	writeErrCh := make(chan error, 1)
	go func() {
		err := spill.WriteArchiveStream(hdr, pipeW)
		_ = pipeW.CloseWithError(err)
		writeErrCh <- err
	}()
	headerBytes, sealErr := chunkfmt.SealArchiveStream(key, settings.Salt, settings.Iterations, pipeR, spill.dir, func(partNum int, sealedPart []byte) error {
		if err := client.UploadFile(sessionID, "blob", chunkfmt.SealArchivePartName(partNum), sealedPart); err != nil {
			return fmt.Errorf("upload sealed archive part %d: %w", partNum, err)
		}
		return nil
	})
	_ = pipeR.Close()
	wErr := <-writeErrCh
	if sealErr != nil {
		return nil, fmt.Errorf("seal archive: %w", sealErr)
	}
	if wErr != nil {
		return nil, fmt.Errorf("encode sealed archive: %w", wErr)
	}

	if err := client.UploadFile(sessionID, "blob", chunkfmt.SealHeaderFile, headerBytes); err != nil {
		return nil, fmt.Errorf("upload sealed header: %w", err)
	}

	// Stream sorted, deduplicated piece digests into bounded seal\pieces-NNNN.didx parts.
	if err := spill.EmitDidxParts(maxSealedDidxEntriesPerPart, func(partNum int, didxBytes []byte) error {
		if err := client.UploadFile(sessionID, "dynamic-index", chunkfmt.SealIndexPartName(partNum), didxBytes); err != nil {
			return fmt.Errorf("upload sealed piece list part %d: %w", partNum, err)
		}
		return nil
	}); err != nil {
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

func feedOpenFileSealedStream(fh *os.File, rel string, rec *metaRecorder, dst io.Writer, buf []byte) (sealedFile, [32]byte, metaEntry, fileID, bool, error) {
	fi, err := fh.Stat()
	if err != nil {
		return sealedFile{}, [32]byte{}, metaEntry{}, fileID{}, false, err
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
		return sealedFile{}, [32]byte{}, metaEntry{}, fileID{}, false, err
	}
	fid, links, ok := fileIdentity(fh)
	return sf, sum, e, fid, ok && links > 1, nil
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
	spill            *sealedBackupSpill
	archivePieces    []sealedPiece     // unused when spill != nil; kept for legacy unit tests
	pieceSealedSizes map[string]uint64 // unused when spill != nil; kept for legacy unit tests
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
	return startSealedPieceStreamWithSpill(c, sessionID, key, nil)
}

func startSealedPieceStreamWithSpill(c *client, sessionID string, key chunkfmt.SealKey, spill *sealedBackupSpill) *sealedPieceStream {
	pr, pw := io.Pipe()
	s := &sealedPieceStream{
		pr:               pr,
		pw:               pw,
		done:             make(chan error, 1),
		client:           c,
		sessionID:        sessionID,
		key:              key,
		spill:            spill,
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
	id, sealed, err := chunkfmt.SealPiece(s.key, plain)
	if err != nil {
		return fmt.Errorf("seal piece: %w", err)
	}
	if s.spill != nil {
		if err := s.spill.AddPiece(id, int64(len(plain)), uint64(len(sealed))); err != nil {
			return err
		}
	} else {
		s.archivePieces = append(s.archivePieces, sealedPiece{
			ID:   id,
			Size: int64(len(plain)),
		})
		if s.pieceSealedSizes != nil {
			s.pieceSealedSizes[id] = uint64(len(sealed))
		}
	}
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
		if len(s.knownIDs) >= maxKnownSealedIDs {
			clear(s.knownIDs)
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
