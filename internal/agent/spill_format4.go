package agent

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
)

const (
	noMetaOffset uint64 = ^uint64(0)

	fileRoleNormal   byte = 0
	fileRoleLeader   byte = 1
	fileRoleFollower byte = 2
)

type spilledFormat4Archive struct {
	dir              string
	layout           *sealedStreamLayout
	summary          *sealedStreamSummary
	pieceDisk        *sealedPieceIndexDisk
	filesPath        string
	fileMetaOffPath  string
	fileRolePath     string
	deferredPath     string
	deferredCount    int64
	leaderSet        *diskPathSet
	metaPath         string
	metaWrittenCount int64
	linksPath        string
	linksCount       int64
	dirSorter        *pathKindSorter
	planSorter       *pathKindSorter
	clashSorter      *strPairSorter
	metaProblemCount int64
	winSDFiles       int
	winSDFolders     int
	skippedLinks     int
	skippedLinkPaths []string
}

func (a *spilledFormat4Archive) Close() error {
	if a == nil {
		return nil
	}
	if a.pieceDisk != nil {
		_ = a.pieceDisk.Close()
	}
	if a.dirSorter != nil {
		_ = a.dirSorter.Close()
	}
	if a.planSorter != nil {
		_ = a.planSorter.Close()
	}
	if a.clashSorter != nil {
		_ = a.clashSorter.Close()
	}
	if a.leaderSet != nil {
		_ = a.leaderSet.Close()
	}
	if a.dir != "" {
		err := os.RemoveAll(a.dir)
		a.dir = ""
		return err
	}
	return nil
}

type spilledFileRec struct {
	idx      int64
	rel      string
	size     int64
	startOff int64
	wantSum  [32]byte
}

func writeSpilledFileRec(w io.Writer, r spilledFileRec) (int64, error) {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(r.rel)))
	if _, err := w.Write(hdr[:]); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.rel); err != nil {
		return 0, err
	}
	var tail [56]byte
	binary.LittleEndian.PutUint64(tail[0:8], uint64(r.idx))
	binary.LittleEndian.PutUint64(tail[8:16], uint64(r.size))
	binary.LittleEndian.PutUint64(tail[16:24], uint64(r.startOff))
	copy(tail[24:56], r.wantSum[:])
	if _, err := w.Write(tail[:]); err != nil {
		return 0, err
	}
	return int64(4 + len(r.rel) + 56), nil
}

func readSpilledFileRec(br *bufio.Reader, scratch *[]byte) (spilledFileRec, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return spilledFileRec{}, err
	}
	pLenU := binary.LittleEndian.Uint32(hdr[:])
	if pLenU > uint32(maxSealedPathBytes) {
		return spilledFileRec{}, fmt.Errorf("spilled file path length %d exceeds limit", pLenU)
	}
	pLen := int(pLenU)
	if cap(*scratch) < pLen {
		*scratch = make([]byte, pLen)
	}
	pBytes := (*scratch)[:pLen]
	if _, err := io.ReadFull(br, pBytes); err != nil {
		return spilledFileRec{}, err
	}
	var tail [56]byte
	if _, err := io.ReadFull(br, tail[:]); err != nil {
		return spilledFileRec{}, err
	}
	var rec spilledFileRec
	rec.rel = string(pBytes)
	rec.idx = int64(binary.LittleEndian.Uint64(tail[0:8]))
	rec.size = int64(binary.LittleEndian.Uint64(tail[8:16]))
	rec.startOff = int64(binary.LittleEndian.Uint64(tail[16:24]))
	copy(rec.wantSum[:], tail[24:56])
	return rec, nil
}

func readSpilledFileRecAt(f *os.File, off int64, scratch *[]byte) (spilledFileRec, error) {
	var hdr [4]byte
	if _, err := f.ReadAt(hdr[:], off); err != nil {
		return spilledFileRec{}, err
	}
	pLenU := binary.LittleEndian.Uint32(hdr[:])
	if pLenU > uint32(maxSealedPathBytes) {
		return spilledFileRec{}, fmt.Errorf("spilled file path length %d exceeds limit", pLenU)
	}
	pLen := int(pLenU)
	if cap(*scratch) < pLen {
		*scratch = make([]byte, pLen)
	}
	pBytes := (*scratch)[:pLen]
	if _, err := f.ReadAt(pBytes, off+4); err != nil {
		return spilledFileRec{}, err
	}
	var tail [56]byte
	if _, err := f.ReadAt(tail[:], off+4+int64(pLen)); err != nil {
		return spilledFileRec{}, err
	}
	var rec spilledFileRec
	rec.rel = string(pBytes)
	rec.idx = int64(binary.LittleEndian.Uint64(tail[0:8]))
	rec.size = int64(binary.LittleEndian.Uint64(tail[8:16]))
	rec.startOff = int64(binary.LittleEndian.Uint64(tail[16:24]))
	copy(rec.wantSum[:], tail[24:56])
	return rec, nil
}

func readSpilledMetaAt(f *os.File, off uint64, scratch *[]byte) (metaEntry, error) {
	var hdr [4]byte
	if _, err := f.ReadAt(hdr[:], int64(off)); err != nil {
		return metaEntry{}, err
	}
	mLenU := binary.LittleEndian.Uint32(hdr[:])
	if mLenU > uint32(maxMetaLine) {
		return metaEntry{}, errMetaTooLarge
	}
	mLen := int(mLenU)
	if cap(*scratch) < mLen {
		*scratch = make([]byte, mLen)
	}
	mBytes := (*scratch)[:mLen]
	if _, err := f.ReadAt(mBytes, int64(off)+4); err != nil {
		return metaEntry{}, err
	}
	var e metaEntry
	if err := json.Unmarshal(mBytes, &e); err != nil {
		return metaEntry{}, err
	}
	return e.fromWire(), nil
}

func readSpilledMetaSeq(br *bufio.Reader, scratch *[]byte) (metaEntry, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return metaEntry{}, err
	}
	mLenU := binary.LittleEndian.Uint32(hdr[:])
	if mLenU > uint32(maxMetaLine) {
		return metaEntry{}, errMetaTooLarge
	}
	mLen := int(mLenU)
	if cap(*scratch) < mLen {
		*scratch = make([]byte, mLen)
	}
	mBytes := (*scratch)[:mLen]
	if _, err := io.ReadFull(br, mBytes); err != nil {
		return metaEntry{}, err
	}
	var e metaEntry
	if err := json.Unmarshal(mBytes, &e); err != nil {
		return metaEntry{}, err
	}
	return e.fromWire(), nil
}

func expectEOF(br *bufio.Reader, what string) error {
	var one [1]byte
	n, err := br.Read(one[:])
	if err == io.EOF && n == 0 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return fmt.Errorf("%s: unexpected trailing bytes", what)
}

type deferredHardLinkRec struct {
	rel         string
	lead        string
	size        int64
	startOff    int64
	wantSum     string
	metaOff     uint64
	leadSize    int64
	leadWantSum string
	leadMetaOff uint64
}

func writeDeferredHardLinkRec(w io.Writer, r deferredHardLinkRec) error {
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(r.rel)))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(r.lead)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(w, r.rel); err != nil {
		return err
	}
	if _, err := io.WriteString(w, r.lead); err != nil {
		return err
	}
	ws, err := hex.DecodeString(r.wantSum)
	if err != nil || len(ws) != 32 {
		return fmt.Errorf("invalid follower sha256 %q", r.wantSum)
	}
	lws, err := hex.DecodeString(r.leadWantSum)
	if err != nil || len(lws) != 32 {
		return fmt.Errorf("invalid leader sha256 %q", r.leadWantSum)
	}
	var tail [104]byte
	binary.LittleEndian.PutUint64(tail[0:8], uint64(r.size))
	binary.LittleEndian.PutUint64(tail[8:16], uint64(r.startOff))
	binary.LittleEndian.PutUint64(tail[16:24], r.metaOff)
	binary.LittleEndian.PutUint64(tail[24:32], uint64(r.leadSize))
	binary.LittleEndian.PutUint64(tail[32:40], r.leadMetaOff)
	copy(tail[40:72], ws)
	copy(tail[72:104], lws)
	_, err = w.Write(tail[:])
	return err
}

func readDeferredHardLinkRec(br *bufio.Reader, scratch *[]byte) (deferredHardLinkRec, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return deferredHardLinkRec{}, err
	}
	n1U := binary.LittleEndian.Uint32(hdr[0:4])
	n2U := binary.LittleEndian.Uint32(hdr[4:8])
	if n1U > uint32(maxSealedPathBytes) || n2U > uint32(maxSealedPathBytes) {
		return deferredHardLinkRec{}, fmt.Errorf("deferred hard link path lengths (%d,%d) exceed limit", n1U, n2U)
	}
	n1, n2 := int(n1U), int(n2U)
	tot := n1 + n2
	if cap(*scratch) < tot {
		*scratch = make([]byte, tot)
	}
	buf := (*scratch)[:tot]
	if _, err := io.ReadFull(br, buf); err != nil {
		return deferredHardLinkRec{}, err
	}
	var tail [104]byte
	if _, err := io.ReadFull(br, tail[:]); err != nil {
		return deferredHardLinkRec{}, err
	}
	return deferredHardLinkRec{
		rel:         string(buf[:n1]),
		lead:        string(buf[n1:tot]),
		size:        int64(binary.LittleEndian.Uint64(tail[0:8])),
		startOff:    int64(binary.LittleEndian.Uint64(tail[8:16])),
		metaOff:     binary.LittleEndian.Uint64(tail[16:24]),
		leadSize:    int64(binary.LittleEndian.Uint64(tail[24:32])),
		leadMetaOff: binary.LittleEndian.Uint64(tail[32:40]),
		wantSum:     hex.EncodeToString(tail[40:72]),
		leadWantSum: hex.EncodeToString(tail[72:104]),
	}, nil
}

func spillAndValidateFormat4(c *client, cfg Config, typ, id, ts string, layout *sealedStreamLayout, spillParent string) (*spilledFormat4Archive, error) {
	dir, err := os.MkdirTemp(spillParent, "ebs-seal-restore-*")
	if err != nil {
		return nil, err
	}
	out := &spilledFormat4Archive{
		dir:             dir,
		layout:          layout,
		filesPath:       filepath.Join(dir, "files.bin"),
		fileMetaOffPath: filepath.Join(dir, "file_meta_off.bin"),
		fileRolePath:    filepath.Join(dir, "file_role.bin"),
		deferredPath:    filepath.Join(dir, "deferred_hardlinks.bin"),
		metaPath:        filepath.Join(dir, "meta.bin"),
		linksPath:       filepath.Join(dir, "links.bin"),
	}
	fail := func(e error) (*spilledFormat4Archive, error) {
		_ = out.Close()
		return nil, e
	}

	out.pieceDisk, err = newSealedPieceIndexDisk(dir)
	if err != nil {
		return fail(err)
	}
	pieceSorter, err := newPieceDigestSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer pieceSorter.Close()

	treeSorter, err := newPathKindSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer treeSorter.Close()

	out.dirSorter, err = newDepthPathSorter(dir)
	if err != nil {
		return fail(err)
	}
	out.planSorter, err = newDepthPathSorter(dir)
	if err != nil {
		return fail(err)
	}
	out.clashSorter, err = newStrPairSorter(dir)
	if err != nil {
		return fail(err)
	}

	hardEdges, err := newStrPairSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer hardEdges.Close()
	var hardEdgeCount int64

	filesF, err := os.Create(out.filesPath)
	if err != nil {
		return fail(err)
	}
	filesBW := bufio.NewWriterSize(filesF, 64<<10)

	metaF, err := os.Create(out.metaPath)
	if err != nil {
		_ = filesF.Close()
		return fail(err)
	}
	metaBW := bufio.NewWriterSize(metaF, 64<<10)

	linksF, err := os.Create(out.linksPath)
	if err != nil {
		_ = filesF.Close()
		_ = metaF.Close()
		return fail(err)
	}
	linksBW := bufio.NewWriterSize(linksF, 64<<10)

	keepLinks := runtime.GOOS != "windows"
	rc, err := layout.openStream(c, cfg.Datastore, typ, id, ts)
	if err != nil {
		_ = filesF.Close()
		_ = metaF.Close()
		_ = linksF.Close()
		return fail(err)
	}

	addPlanned := func(p string, kind byte, metaOff uint64) error {
		if err := out.planSorter.AddVal(p, kind, metaOff); err != nil {
			return err
		}
		return out.clashSorter.Add(path.Dir(p)+"\x00"+foldName(path.Base(p)), p, 0)
	}
	addImpliedParents := func(p string) error {
		return addParentDirs(p, func(d string) error {
			if err := out.dirSorter.AddVal(d, pathKindDir, noMetaOffset); err != nil {
				return err
			}
			return addPlanned(d, pathKindDir, noMetaOffset)
		})
	}
	recordSkippedLink := func(p string) {
		out.skippedLinks++
		if len(out.skippedLinkPaths) < MaxLeftOffPaths {
			out.skippedLinkPaths = append(out.skippedLinkPaths, p)
		}
	}

	var metaOff uint64
	summary, readErr := newSealedStreamReader(rc).ReadAll(typ, id, ts, sealedStreamCallbacks{
		OnPiece: func(_ int64, dig [32]byte, _ int64, endOff int64) error {
			if err := out.pieceDisk.Append(uint64(endOff), dig); err != nil {
				return err
			}
			return pieceSorter.Add(dig, 0)
		},
		OnFile: func(idx int64, p string, size int64, sum [32]byte, startOff int64) error {
			if err := treeSorter.AddVal(p, pathKindFile, uint64(idx)); err != nil {
				return err
			}
			if err := addImpliedParents(p); err != nil {
				return err
			}
			if err := addPlanned(p, pathKindFile, noMetaOffset); err != nil {
				return err
			}
			_, err := writeSpilledFileRec(filesBW, spilledFileRec{
				idx:      idx,
				rel:      p,
				size:     size,
				startOff: startOff,
				wantSum:  sum,
			})
			return err
		},
		OnMeta: func(e metaEntry) error {
			raw, merr := marshalNoEscapeHTML(e.toWire())
			if merr != nil {
				return merr
			}
			if len(raw) > maxMetaLine {
				return errMetaTooLarge
			}
			var mHdr [4]byte
			binary.LittleEndian.PutUint32(mHdr[:], uint32(len(raw)))
			recOff := metaOff
			if _, err := metaBW.Write(mHdr[:]); err != nil {
				return err
			}
			if _, err := metaBW.Write(raw); err != nil {
				return err
			}
			metaOff += uint64(4 + len(raw))
			out.metaWrittenCount++

			switch e.Kind {
			case kindDir:
				if len(e.SD) > 0 {
					out.winSDFolders++
				}
				if err := treeSorter.AddVal(e.Path, pathKindDir, recOff); err != nil {
					return err
				}
				if err := out.dirSorter.AddVal(e.Path, pathKindDir, recOff); err != nil {
					return err
				}
				if err := addPlanned(e.Path, pathKindDir, recOff); err != nil {
					return err
				}
				return addImpliedParents(e.Path)
			case kindLink:
				if !keepLinks {
					recordSkippedLink(e.Path)
					return treeSorter.Add(e.Path, pathKindSkippedLink)
				}
				if err := treeSorter.AddVal(e.Path, pathKindLink, recOff); err != nil {
					return err
				}
				if err := addImpliedParents(e.Path); err != nil {
					return err
				}
				if err := addPlanned(e.Path, pathKindLink, recOff); err != nil {
					return err
				}
				if _, err := linksBW.Write(mHdr[:]); err != nil {
					return err
				}
				if _, err := linksBW.Write(raw); err != nil {
					return err
				}
				out.linksCount++
				return nil
			default:
				if len(e.SD) > 0 {
					out.winSDFiles++
				}
				if err := treeSorter.AddVal(e.Path, pathKindMetaFile, recOff); err != nil {
					return err
				}
				if e.Hard != "" {
					if err := treeSorter.Add(e.Path, pathKindHardFollower); err != nil {
						return err
					}
					if err := treeSorter.Add(e.Hard, pathKindHardTarget); err != nil {
						return err
					}
					if err := hardEdges.Add(e.Path, e.Hard, 0); err != nil {
						return err
					}
					hardEdgeCount++
				}
				return nil
			}
		},
		OnSkippedLink: func(p string) error {
			recordSkippedLink(p)
			return treeSorter.Add(p, pathKindSkippedLink)
		},
	})
	closeErr := rc.Close()

	// Check every flush and close error on all spill files.
	flushClose := func(bw *bufio.Writer, f *os.File) error {
		ferr := bw.Flush()
		cerr := f.Close()
		if ferr != nil {
			return ferr
		}
		return cerr
	}
	filesErr := flushClose(filesBW, filesF)
	metaErr := flushClose(metaBW, metaF)
	linksErr := flushClose(linksBW, linksF)

	if readErr != nil {
		return fail(readErr)
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	if filesErr != nil {
		return fail(fmt.Errorf("flush spilled file list: %w", filesErr))
	}
	if metaErr != nil {
		return fail(fmt.Errorf("flush spilled metadata: %w", metaErr))
	}
	if linksErr != nil {
		return fail(fmt.Errorf("flush spilled links: %w", linksErr))
	}
	if err := out.pieceDisk.Flush(); err != nil {
		return fail(err)
	}
	if err := verifyArchivePiecesInDidxParts(c, cfg.Datastore, typ, id, ts, layout.orderedDidxFiles(), pieceSorter, dir); err != nil {
		return fail(err)
	}

	fileMetaSorter, err := newUint64PairSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer fileMetaSorter.Close()

	tv, err := validateSortedTreeDetailed(treeSorter, func(fileIdx, mOff uint64) error {
		return fileMetaSorter.Add(fileIdx, mOff)
	})
	if err != nil {
		return fail(fmt.Errorf("refusing to restore: %w", err))
	}
	out.metaProblemCount = tv.metaProblemCount
	out.summary = summary

	// Build flat sequential file_meta_off.bin (8 bytes per file index).
	if err := writeFlatFileMetaOffsets(out.fileMetaOffPath, summary.FileCount, fileMetaSorter); err != nil {
		return fail(err)
	}

	// Validate cycles and resolve multi-hop hard-link chains before touching dest.
	resolvedPath, err := resolveHardLinksExternal(dir, hardEdges, hardEdgeCount, tv.hasMultiHopHardLinks)
	if err != nil {
		return fail(fmt.Errorf("refusing to restore: %w", err))
	}
	if resolvedPath != "" {
		defer os.Remove(resolvedPath)
		if err := buildSpilledHardLinkPlan(out, resolvedPath); err != nil {
			return fail(err)
		}
	}
	return out, nil
}

func writeFlatFileMetaOffsets(dstPath string, fileCount int64, sorter *uint64PairSorter) error {
	f, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 64<<10)
	var nextIdx uint64
	var buf [8]byte
	writeMissing := func(until uint64) error {
		binary.LittleEndian.PutUint64(buf[:], noMetaOffset)
		for nextIdx < until {
			if _, err := bw.Write(buf[:]); err != nil {
				return err
			}
			nextIdx++
		}
		return nil
	}
	err = sorter.Merge(func(fileIdx, mOff uint64) error {
		if err := writeMissing(fileIdx); err != nil {
			return err
		}
		binary.LittleEndian.PutUint64(buf[:], mOff)
		if _, err := bw.Write(buf[:]); err != nil {
			return err
		}
		nextIdx++
		return nil
	})
	if err == nil {
		err = writeMissing(uint64(fileCount))
	}
	ferr := bw.Flush()
	cerr := f.Close()
	if err != nil {
		return err
	}
	if ferr != nil {
		return ferr
	}
	return cerr
}

// buildSpilledHardLinkPlan joins resolved (follower -> rootLeader) pairs with
// files.bin and file_meta_off.bin in O(1) RAM, writing file_role.bin,
// deferred_hardlinks.bin, and leaderSet.
func buildSpilledHardLinkPlan(out *spilledFormat4Archive, resolvedPath string) error {
	// 1. Sort all files by path -> byte offset in files.bin, persisted to file_locs.bin.
	locSorter, err := newPathKindSorter(out.dir)
	if err != nil {
		return err
	}
	defer locSorter.Close()

	filesF, err := os.Open(out.filesPath)
	if err != nil {
		return err
	}
	defer filesF.Close()

	fbr := bufio.NewReaderSize(filesF, 64<<10)
	var scratch []byte
	var curOff int64
	for i := int64(0); i < out.summary.FileCount; i++ {
		rec, rerr := readSpilledFileRec(fbr, &scratch)
		if rerr != nil {
			return rerr
		}
		if err := locSorter.AddVal(rec.rel, 0, uint64(curOff)); err != nil {
			return err
		}
		curOff += int64(4 + len(rec.rel) + 56)
	}

	locsPath := filepath.Join(out.dir, "file_locs.bin")
	locsF, err := os.Create(locsPath)
	if err != nil {
		return err
	}
	defer os.Remove(locsPath)
	lbw := bufio.NewWriterSize(locsF, 64<<10)
	if err := locSorter.Merge(func(p string, _ byte, off uint64) error {
		return writePathRec(lbw, pathRec{path: p, val: off})
	}); err != nil {
		_ = locsF.Close()
		return err
	}
	if err := lbw.Flush(); err != nil {
		_ = locsF.Close()
		return err
	}
	if err := locsF.Close(); err != nil {
		return err
	}

	metaOffF, err := os.Open(out.fileMetaOffPath)
	if err != nil {
		return err
	}
	defer metaOffF.Close()
	readMetaOff := func(fileIdx int64) (uint64, error) {
		var b [8]byte
		if _, err := metaOffF.ReadAt(b[:], fileIdx*8); err != nil {
			return noMetaOffset, err
		}
		return binary.LittleEndian.Uint64(b[:]), nil
	}

	roleSorter, err := newUint64PairSorter(out.dir)
	if err != nil {
		return err
	}
	defer roleSorter.Close()

	byLeader, err := newStrPairSorter(out.dir)
	if err != nil {
		return err
	}
	defer byLeader.Close()

	// 2. Merge-join file_locs.bin (sorted by path) with resolvedPath (sorted by follower).
	lf1, err := os.Open(locsPath)
	if err != nil {
		return err
	}
	lbr1 := bufio.NewReaderSize(lf1, 64<<10)
	var lScratch1 []byte
	curLoc, haveLoc, err := readPathRec(lbr1, &lScratch1)
	if err != nil {
		_ = lf1.Close()
		return err
	}

	resF, err := os.Open(resolvedPath)
	if err != nil {
		_ = lf1.Close()
		return err
	}
	rbr := bufio.NewReaderSize(resF, 64<<10)
	var rScratch []byte
	for {
		edge, ok, rerr := readStrPairRec(rbr, &rScratch)
		if rerr != nil {
			_ = resF.Close()
			_ = lf1.Close()
			return rerr
		}
		if !ok {
			break
		}
		for haveLoc && curLoc.path < edge.k1 {
			curLoc, haveLoc, err = readPathRec(lbr1, &lScratch1)
			if err != nil {
				_ = resF.Close()
				_ = lf1.Close()
				return err
			}
		}
		if !haveLoc || curLoc.path != edge.k1 {
			_ = resF.Close()
			_ = lf1.Close()
			return fmt.Errorf("refusing to restore: %q is a hard link but has no contents in the backup", edge.k1)
		}
		fRec, ferr := readSpilledFileRecAt(filesF, int64(curLoc.val), &scratch)
		if ferr != nil {
			_ = resF.Close()
			_ = lf1.Close()
			return ferr
		}
		if err := roleSorter.Add(uint64(fRec.idx), uint64(fileRoleFollower)); err != nil {
			_ = resF.Close()
			_ = lf1.Close()
			return err
		}
		// k1=rootLeader, k2=follower, val=follower's byte offset in files.bin
		if err := byLeader.Add(edge.k2, edge.k1, curLoc.val); err != nil {
			_ = resF.Close()
			_ = lf1.Close()
			return err
		}
	}
	_ = resF.Close()
	_ = lf1.Close()

	// 3. Merge-join byLeader (sorted by rootLeader) with file_locs.bin to emit deferred_hardlinks.bin.
	out.leaderSet, err = newDiskPathSet(out.dir)
	if err != nil {
		return err
	}
	lf2, err := os.Open(locsPath)
	if err != nil {
		return err
	}
	defer lf2.Close()
	lbr2 := bufio.NewReaderSize(lf2, 64<<10)
	var lScratch2 []byte
	curLoc2, haveLoc2, err := readPathRec(lbr2, &lScratch2)
	if err != nil {
		return err
	}

	defF, err := os.Create(out.deferredPath)
	if err != nil {
		return err
	}
	defBW := bufio.NewWriterSize(defF, 64<<10)
	var lastLeader string
	var leadRec spilledFileRec
	var leadMetaOff uint64

	merr := byLeader.Merge(func(lead, foll string, follFileOff uint64) error {
		if lead != lastLeader {
			for haveLoc2 && curLoc2.path < lead {
				var rerr error
				curLoc2, haveLoc2, rerr = readPathRec(lbr2, &lScratch2)
				if rerr != nil {
					return rerr
				}
			}
			if !haveLoc2 || curLoc2.path != lead {
				return fmt.Errorf("refusing to restore: %q is a hard link to %q, which is not a file in the backup", foll, lead)
			}
			var rerr error
			leadRec, rerr = readSpilledFileRecAt(filesF, int64(curLoc2.val), &scratch)
			if rerr != nil {
				return rerr
			}
			leadMetaOff, rerr = readMetaOff(leadRec.idx)
			if rerr != nil {
				return rerr
			}
			if err := roleSorter.Add(uint64(leadRec.idx), uint64(fileRoleLeader)); err != nil {
				return err
			}
			if err := out.leaderSet.Add(lead); err != nil {
				return err
			}
			lastLeader = lead
		}
		fRec, rerr := readSpilledFileRecAt(filesF, int64(follFileOff), &scratch)
		if rerr != nil {
			return rerr
		}
		fMetaOff, rerr := readMetaOff(fRec.idx)
		if rerr != nil {
			return rerr
		}
		if err := writeDeferredHardLinkRec(defBW, deferredHardLinkRec{
			rel:         fRec.rel,
			lead:        lead,
			size:        fRec.size,
			startOff:    fRec.startOff,
			wantSum:     hex.EncodeToString(fRec.wantSum[:]),
			metaOff:     fMetaOff,
			leadSize:    leadRec.size,
			leadWantSum: hex.EncodeToString(leadRec.wantSum[:]),
			leadMetaOff: leadMetaOff,
		}); err != nil {
			return err
		}
		out.deferredCount++
		return nil
	})
	ferr := defBW.Flush()
	cerr := defF.Close()
	if merr != nil {
		return merr
	}
	if ferr != nil {
		return ferr
	}
	if cerr != nil {
		return cerr
	}

	// 4. Write flat file_role.bin (1 byte per file index).
	rf, err := os.Create(out.fileRolePath)
	if err != nil {
		return err
	}
	rbw := bufio.NewWriterSize(rf, 64<<10)
	var nextIdx uint64
	writeZeros := func(until uint64) error {
		for nextIdx < until {
			if err := rbw.WriteByte(fileRoleNormal); err != nil {
				return err
			}
			nextIdx++
		}
		return nil
	}
	rerr := roleSorter.Merge(func(fileIdx, role uint64) error {
		if err := writeZeros(fileIdx); err != nil {
			return err
		}
		if err := rbw.WriteByte(byte(role)); err != nil {
			return err
		}
		nextIdx++
		return nil
	})
	if rerr == nil {
		rerr = writeZeros(uint64(out.summary.FileCount))
	}
	rferr := rbw.Flush()
	rcerr := rf.Close()
	if rerr != nil {
		return rerr
	}
	if rferr != nil {
		return rferr
	}
	if err := out.leaderSet.Freeze(); err != nil {
		return err
	}
	return rcerr
}
