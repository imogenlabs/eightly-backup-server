package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// ---------------------------------------------------------------------------
// Unsealed spilled archive record codecs and external hard-link planner
// ---------------------------------------------------------------------------

type spilledUnsealedFileRec struct {
	idx  int64
	name string
	csum string
	rel  string
}

func (r spilledUnsealedFileRec) asRestoreFile() restoreFile {
	return restoreFile{name: r.name, csum: r.csum, rel: r.rel}
}

func writeSpilledUnsealedFileRec(w io.Writer, r spilledUnsealedFileRec) (int64, error) {
	var hdr [20]byte
	binary.LittleEndian.PutUint64(hdr[0:8], uint64(r.idx))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(r.name)))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(r.csum)))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(r.rel)))
	if _, err := w.Write(hdr[:]); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.name); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.csum); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.rel); err != nil {
		return 0, err
	}
	return int64(20 + len(r.name) + len(r.csum) + len(r.rel)), nil
}

func readSpilledUnsealedFileRec(br *bufio.Reader, scratch *[]byte) (spilledUnsealedFileRec, error) {
	var hdr [20]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return spilledUnsealedFileRec{}, err
	}
	idx := int64(binary.LittleEndian.Uint64(hdr[0:8]))
	nLen := binary.LittleEndian.Uint32(hdr[8:12])
	cLen := binary.LittleEndian.Uint32(hdr[12:16])
	rLen := binary.LittleEndian.Uint32(hdr[16:20])
	if nLen > uint32(maxSealedPathBytes) || cLen > uint32(maxSealedPathBytes) || rLen > uint32(maxSealedPathBytes) {
		return spilledUnsealedFileRec{}, fmt.Errorf("spilled unsealed file record lengths (%d,%d,%d) exceed limit", nLen, cLen, rLen)
	}
	tot := int(nLen) + int(cLen) + int(rLen)
	if cap(*scratch) < tot {
		*scratch = make([]byte, tot)
	}
	buf := (*scratch)[:tot]
	if _, err := io.ReadFull(br, buf); err != nil {
		return spilledUnsealedFileRec{}, err
	}
	return spilledUnsealedFileRec{
		idx:  idx,
		name: string(buf[:nLen]),
		csum: string(buf[nLen : nLen+cLen]),
		rel:  string(buf[nLen+cLen : tot]),
	}, nil
}

func readSpilledUnsealedFileRecAt(f *os.File, off int64, scratch *[]byte) (spilledUnsealedFileRec, error) {
	var hdr [20]byte
	if _, err := f.ReadAt(hdr[:], off); err != nil {
		return spilledUnsealedFileRec{}, err
	}
	idx := int64(binary.LittleEndian.Uint64(hdr[0:8]))
	nLen := binary.LittleEndian.Uint32(hdr[8:12])
	cLen := binary.LittleEndian.Uint32(hdr[12:16])
	rLen := binary.LittleEndian.Uint32(hdr[16:20])
	if nLen > uint32(maxSealedPathBytes) || cLen > uint32(maxSealedPathBytes) || rLen > uint32(maxSealedPathBytes) {
		return spilledUnsealedFileRec{}, fmt.Errorf("spilled unsealed file record lengths (%d,%d,%d) exceed limit", nLen, cLen, rLen)
	}
	tot := int(nLen) + int(cLen) + int(rLen)
	if cap(*scratch) < tot {
		*scratch = make([]byte, tot)
	}
	buf := (*scratch)[:tot]
	if _, err := f.ReadAt(buf, off+20); err != nil {
		return spilledUnsealedFileRec{}, err
	}
	return spilledUnsealedFileRec{
		idx:  idx,
		name: string(buf[:nLen]),
		csum: string(buf[nLen : nLen+cLen]),
		rel:  string(buf[nLen+cLen : tot]),
	}, nil
}

type deferredUnsealedHardLinkRec struct {
	rel         string
	lead        string
	name        string
	csum        string
	metaOff     uint64
	leadMetaOff uint64
}

func writeDeferredUnsealedHardLinkRec(w io.Writer, r deferredUnsealedHardLinkRec) (int64, error) {
	var hdr [32]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(r.rel)))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(r.lead)))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(r.name)))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(r.csum)))
	binary.LittleEndian.PutUint64(hdr[16:24], r.metaOff)
	binary.LittleEndian.PutUint64(hdr[24:32], r.leadMetaOff)
	if _, err := w.Write(hdr[:]); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.rel); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.lead); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.name); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w, r.csum); err != nil {
		return 0, err
	}
	return int64(32 + len(r.rel) + len(r.lead) + len(r.name) + len(r.csum)), nil
}

func readDeferredUnsealedHardLinkRec(br *bufio.Reader, scratch *[]byte) (deferredUnsealedHardLinkRec, error) {
	var hdr [32]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return deferredUnsealedHardLinkRec{}, err
	}
	n1 := binary.LittleEndian.Uint32(hdr[0:4])
	n2 := binary.LittleEndian.Uint32(hdr[4:8])
	n3 := binary.LittleEndian.Uint32(hdr[8:12])
	n4 := binary.LittleEndian.Uint32(hdr[12:16])
	if n1 > uint32(maxSealedPathBytes) || n2 > uint32(maxSealedPathBytes) || n3 > uint32(maxSealedPathBytes) || n4 > uint32(maxSealedPathBytes) {
		return deferredUnsealedHardLinkRec{}, fmt.Errorf("deferred hard link record lengths (%d,%d,%d,%d) exceed limit", n1, n2, n3, n4)
	}
	tot := int(n1) + int(n2) + int(n3) + int(n4)
	if cap(*scratch) < tot {
		*scratch = make([]byte, tot)
	}
	buf := (*scratch)[:tot]
	if _, err := io.ReadFull(br, buf); err != nil {
		return deferredUnsealedHardLinkRec{}, err
	}
	p1 := int(n1)
	p2 := p1 + int(n2)
	p3 := p2 + int(n3)
	return deferredUnsealedHardLinkRec{
		rel:         string(buf[:p1]),
		lead:        string(buf[p1:p2]),
		name:        string(buf[p2:p3]),
		csum:        string(buf[p3:tot]),
		metaOff:     binary.LittleEndian.Uint64(hdr[16:24]),
		leadMetaOff: binary.LittleEndian.Uint64(hdr[24:32]),
	}, nil
}

// hashDynamicEntries returns a collision-resistant SHA-256 fingerprint of a
// dynamic index's ordered (EndOffset, Digest) list so hard-link leaders do not
// need to retain their full chunk slices in memory.
func hashDynamicEntries(entries []chunkfmt.DynamicEntry) [32]byte {
	h := sha256.New()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(len(entries)))
	h.Write(b[:])
	for _, e := range entries {
		binary.LittleEndian.PutUint64(b[:], e.EndOffset)
		h.Write(b[:])
		h.Write(e.Digest[:])
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// forEachDeferredUnsealedFollower streams every deferred follower record for
// lead from defF using ReadAt (via SectionReader), leaving defF's offset intact.
func forEachDeferredUnsealedFollower(defF *os.File, leaderGroupKV *diskBytesMap, lead string, fn func(deferredUnsealedHardLinkRec) error) error {
	if defF == nil || leaderGroupKV == nil {
		return nil
	}
	val, ok, err := leaderGroupKV.Get(lead)
	if err != nil || !ok || len(val) < 16 {
		return err
	}
	startOff := int64(binary.LittleEndian.Uint64(val[0:8]))
	count := binary.LittleEndian.Uint64(val[8:16])
	sr := io.NewSectionReader(defF, startOff, math.MaxInt64-startOff)
	br := bufio.NewReaderSize(sr, 8<<10)
	var scratch []byte
	for i := uint64(0); i < count; i++ {
		rec, rerr := readDeferredUnsealedHardLinkRec(br, &scratch)
		if rerr != nil {
			return rerr
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}

// buildSpilledUnsealedHardLinkPlan joins resolved (follower -> rootLeader)
// pairs with ufiles.bin and file_meta_off.bin in O(1) RAM, writing
// file_role.bin, deferred_hardlinks.bin, leaderSet, and leaderGroupKV.
func buildSpilledUnsealedHardLinkPlan(out *spilledUnsealedArchive, resolvedPath string) error {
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
	for i := int64(0); i < out.fileCount; i++ {
		rec, rerr := readSpilledUnsealedFileRec(fbr, &scratch)
		if rerr != nil {
			return rerr
		}
		if err := locSorter.AddVal(rec.rel, 0, uint64(curOff)); err != nil {
			return err
		}
		curOff += int64(20 + len(rec.name) + len(rec.csum) + len(rec.rel))
	}

	locsPath := filepath.Join(out.dir, "ufile_locs.bin")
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

	// Merge-join ufile_locs.bin (sorted by path) with resolvedPath (sorted by follower).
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
		fRec, ferr := readSpilledUnsealedFileRecAt(filesF, int64(curLoc.val), &scratch)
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
		if err := byLeader.Add(edge.k2, edge.k1, curLoc.val); err != nil {
			_ = resF.Close()
			_ = lf1.Close()
			return err
		}
	}
	_ = resF.Close()
	_ = lf1.Close()

	// Merge-join byLeader (sorted by rootLeader) with ufile_locs.bin to emit
	// deferred_hardlinks.bin, leaderSet, leaderGroupKV, and fileRoleLeader.
	out.leaderSet, err = newDiskPathSet(out.dir)
	if err != nil {
		return err
	}
	out.leaderGroupKV, err = newDiskBytesMap(out.dir, 16)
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

	var (
		lastLeader    string
		leadFile      spilledUnsealedFileRec
		leadMOff      uint64
		curDefOff     int64
		groupStartOff int64
		groupCount    uint64
	)
	flushGroup := func() error {
		if lastLeader == "" || groupCount == 0 {
			return nil
		}
		var val [16]byte
		binary.LittleEndian.PutUint64(val[0:8], uint64(groupStartOff))
		binary.LittleEndian.PutUint64(val[8:16], groupCount)
		return out.leaderGroupKV.Put(lastLeader, val[:])
	}

	merr := byLeader.Merge(func(lead, foll string, follFileOff uint64) error {
		if lead != lastLeader {
			if err := flushGroup(); err != nil {
				return err
			}
			for haveLoc2 && curLoc2.path < lead {
				var rerr error
				curLoc2, haveLoc2, rerr = readPathRec(lbr2, &lScratch2)
				if rerr != nil {
					return rerr
				}
			}
			if !haveLoc2 || curLoc2.path != lead {
				return fmt.Errorf("refusing to restore: hard link target %q is not a file in the backup", lead)
			}
			var rerr error
			leadFile, rerr = readSpilledUnsealedFileRecAt(filesF, int64(curLoc2.val), &scratch)
			if rerr != nil {
				return rerr
			}
			leadMOff, rerr = readMetaOff(leadFile.idx)
			if rerr != nil {
				return rerr
			}
			if err := out.leaderSet.Add(lead); err != nil {
				return err
			}
			if err := roleSorter.Add(uint64(leadFile.idx), uint64(fileRoleLeader)); err != nil {
				return err
			}
			lastLeader = lead
			groupStartOff = curDefOff
			groupCount = 0
		}
		fRec, ferr := readSpilledUnsealedFileRecAt(filesF, int64(follFileOff), &scratch)
		if ferr != nil {
			return ferr
		}
		fMOff, ferr := readMetaOff(fRec.idx)
		if ferr != nil {
			return ferr
		}
		n, werr := writeDeferredUnsealedHardLinkRec(defBW, deferredUnsealedHardLinkRec{
			rel:         foll,
			lead:        lead,
			name:        fRec.name,
			csum:        fRec.csum,
			metaOff:     fMOff,
			leadMetaOff: leadMOff,
		})
		if werr != nil {
			return werr
		}
		curDefOff += n
		groupCount++
		out.deferredCount++
		return nil
	})
	if merr == nil {
		merr = flushGroup()
	}
	dferr := defBW.Flush()
	dcerr := defF.Close()
	if merr != nil {
		return merr
	}
	if dferr != nil {
		return dferr
	}
	if dcerr != nil {
		return dcerr
	}
	if err := out.leaderSet.Freeze(); err != nil {
		return err
	}
	if err := out.leaderGroupKV.Freeze(); err != nil {
		return err
	}

	// Write flat file_role.bin (1 byte per file index).
	roleF, err := os.Create(out.fileRolePath)
	if err != nil {
		return err
	}
	rbw := bufio.NewWriterSize(roleF, 64<<10)
	var nextIdx uint64
	writeNormalUntil := func(until uint64) error {
		for nextIdx < until {
			if err := rbw.WriteByte(fileRoleNormal); err != nil {
				return err
			}
			nextIdx++
		}
		return nil
	}
	rmerr := roleSorter.Merge(func(fileIdx, role uint64) error {
		if err := writeNormalUntil(fileIdx); err != nil {
			return err
		}
		if err := rbw.WriteByte(byte(role)); err != nil {
			return err
		}
		nextIdx++
		return nil
	})
	if rmerr == nil {
		rmerr = writeNormalUntil(uint64(out.fileCount))
	}
	rferr := rbw.Flush()
	rcerr := roleF.Close()
	if rmerr != nil {
		return rmerr
	}
	if rferr != nil {
		return rferr
	}
	return rcerr
}
