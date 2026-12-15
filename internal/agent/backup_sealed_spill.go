package agent

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// sealedBackupSpill holds temporary spill files on disk during a format-4
// sealed backup so pieces, files, metadata, and hard links settle in O(1) RAM.
type sealedBackupSpill struct {
	dir          string
	piecesFile   *os.File
	piecesBW     *bufio.Writer
	filesFile    *os.File
	filesBW      *bufio.Writer
	metaFile     *os.File
	metaBW       *bufio.Writer
	hardMetaFile *os.File
	hardMetaBW   *bufio.Writer
	hardByInode  *strPairSorter
	hardCount    int64
	pieceSizes   *pieceDigestSorter
	pathCheck    *pathKindSorter
	pieceCount   int64
	fileCount    int64
	metaCount    int64
	pieceSum     int64
	fileSum      int64
}

func newSealedBackupSpill() (*sealedBackupSpill, error) {
	dir, err := os.MkdirTemp("", "ebs-seal-backup-*")
	if err != nil {
		return nil, fmt.Errorf("create sealed backup temp dir: %w", err)
	}
	cleanup := func(s *sealedBackupSpill) {
		_ = s.Close()
	}
	s := &sealedBackupSpill{dir: dir}
	if s.piecesFile, err = os.Create(filepath.Join(dir, "pieces.tmp")); err != nil {
		cleanup(s)
		return nil, err
	}
	s.piecesBW = bufio.NewWriterSize(s.piecesFile, 64<<10)

	if s.filesFile, err = os.Create(filepath.Join(dir, "files.tmp")); err != nil {
		cleanup(s)
		return nil, err
	}
	s.filesBW = bufio.NewWriterSize(s.filesFile, 64<<10)

	if s.metaFile, err = os.Create(filepath.Join(dir, "meta.tmp")); err != nil {
		cleanup(s)
		return nil, err
	}
	s.metaBW = bufio.NewWriterSize(s.metaFile, 64<<10)

	if s.pieceSizes, err = newPieceDigestSorter(dir); err != nil {
		cleanup(s)
		return nil, err
	}
	if s.pathCheck, err = newPathKindSorter(dir); err != nil {
		cleanup(s)
		return nil, err
	}
	return s, nil
}

func (s *sealedBackupSpill) AddPiece(idHex string, plainSize int64, sealedSize uint64) error {
	if plainSize <= 0 || plainSize > chunkfmt.MaxSealedPiecePlaintext {
		return fmt.Errorf("sealed piece plaintext size %d outside allowed range 1..%d", plainSize, chunkfmt.MaxSealedPiecePlaintext)
	}
	nextSum, ok := addInt64Checked(s.pieceSum, plainSize)
	if !ok {
		return errors.New("sealed archive piece sizes overflow int64")
	}
	raw, err := hex.DecodeString(idHex)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("invalid piece id %q", idHex)
	}
	var dig [32]byte
	copy(dig[:], raw)
	var rec [40]byte
	copy(rec[0:32], dig[:])
	binary.LittleEndian.PutUint64(rec[32:40], uint64(plainSize))
	if _, err := s.piecesBW.Write(rec[:]); err != nil {
		return err
	}
	if err := s.pieceSizes.Add(dig, sealedSize); err != nil {
		return err
	}
	s.pieceCount++
	s.pieceSum = nextSum
	return nil
}

func (s *sealedBackupSpill) AddFile(p string, size int64, sum [32]byte) error {
	if len(p) == 0 || len(p) > maxSealedPathBytes {
		return fmt.Errorf("sealed file path length %d outside allowed range 1..%d", len(p), maxSealedPathBytes)
	}
	if size < 0 {
		return fmt.Errorf("sealed file %q has negative size %d", p, size)
	}
	nextSum, ok := addInt64Checked(s.fileSum, size)
	if !ok {
		return errors.New("sealed archive file sizes overflow int64")
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(p)))
	if _, err := s.filesBW.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(s.filesBW, p); err != nil {
		return err
	}
	var tail [40]byte
	binary.LittleEndian.PutUint64(tail[0:8], uint64(size))
	copy(tail[8:40], sum[:])
	if _, err := s.filesBW.Write(tail[:]); err != nil {
		return err
	}
	if err := s.pathCheck.Add(p, pathKindFile); err != nil {
		return err
	}
	s.fileCount++
	s.fileSum = nextSum
	return nil
}

func (s *sealedBackupSpill) AddMeta(e metaEntry) error {
	raw, err := marshalNoEscapeHTML(e.toWire())
	if err != nil {
		return err
	}
	if len(raw) > maxMetaLine {
		return errMetaTooLarge
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := s.metaBW.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := s.metaBW.Write(raw); err != nil {
		return err
	}
	var pk byte
	switch e.Kind {
	case kindDir:
		pk = pathKindDir
	case kindLink:
		pk = pathKindLink
	default:
		pk = pathKindMetaFile
	}
	if err := s.pathCheck.AddVal(e.Path, pk, uint64(s.metaCount)); err != nil {
		return err
	}
	s.metaCount++
	return nil
}

func (s *sealedBackupSpill) Flush() error {
	for _, bw := range []*bufio.Writer{s.piecesBW, s.filesBW, s.metaBW} {
		if bw != nil {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteArchiveStream streams Header + spilled pieces + spilled files + spilled
// meta + Trailer into dst in O(1) RAM.
func (s *sealedBackupSpill) WriteArchiveStream(hdr sealedStreamHeader, dst io.Writer) error {
	if err := s.Flush(); err != nil {
		return err
	}
	w := newSealedStreamWriter(dst)
	if err := w.WriteHeader(hdr); err != nil {
		return err
	}

	// 1. Pieces
	if _, err := s.piecesFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	pbr := bufio.NewReaderSize(s.piecesFile, 64<<10)
	var pRec [40]byte
	for i := int64(0); i < s.pieceCount; i++ {
		if _, err := io.ReadFull(pbr, pRec[:]); err != nil {
			return err
		}
		var dig [32]byte
		copy(dig[:], pRec[0:32])
		sz := int64(binary.LittleEndian.Uint64(pRec[32:40]))
		if err := w.WritePiece(dig, sz); err != nil {
			return err
		}
	}

	// 2. Files
	if _, err := s.filesFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	fbr := bufio.NewReaderSize(s.filesFile, 64<<10)
	var lenBuf [4]byte
	var fTail [40]byte
	var scratch []byte
	for i := int64(0); i < s.fileCount; i++ {
		if _, err := io.ReadFull(fbr, lenBuf[:]); err != nil {
			return err
		}
		pLenU := binary.LittleEndian.Uint32(lenBuf[:])
		if pLenU == 0 || pLenU > uint32(maxSealedPathBytes) {
			return fmt.Errorf("spilled file path length %d outside allowed range 1..%d", pLenU, maxSealedPathBytes)
		}
		pLen := int(pLenU)
		if cap(scratch) < pLen {
			scratch = make([]byte, pLen)
		}
		pBytes := scratch[:pLen]
		if _, err := io.ReadFull(fbr, pBytes); err != nil {
			return err
		}
		if _, err := io.ReadFull(fbr, fTail[:]); err != nil {
			return err
		}
		sz := int64(binary.LittleEndian.Uint64(fTail[0:8]))
		var sum [32]byte
		copy(sum[:], fTail[8:40])
		if err := w.WriteFile(string(pBytes), sz, sum); err != nil {
			return err
		}
	}

	// 3. Meta (already wire-encoded JSON)
	if _, err := s.metaFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	mbr := bufio.NewReaderSize(s.metaFile, 64<<10)
	var mHdr [5]byte
	for i := int64(0); i < s.metaCount; i++ {
		if _, err := io.ReadFull(mbr, lenBuf[:]); err != nil {
			return err
		}
		mLenU := binary.LittleEndian.Uint32(lenBuf[:])
		if mLenU == 0 || mLenU > uint32(maxMetaLine) {
			return fmt.Errorf("spilled metadata length %d outside allowed range 1..%d", mLenU, maxMetaLine)
		}
		mLen := int(mLenU)
		if cap(scratch) < mLen {
			scratch = make([]byte, mLen)
		}
		mBytes := scratch[:mLen]
		if _, err := io.ReadFull(mbr, mBytes); err != nil {
			return err
		}
		w.stage = 4
		mHdr[0] = sealedRecMeta
		binary.LittleEndian.PutUint32(mHdr[1:5], mLenU)
		if _, err := w.bw.Write(mHdr[:]); err != nil {
			return err
		}
		if _, err := w.bw.Write(mBytes); err != nil {
			return err
		}
		w.metaCount++
	}

	return w.Close()
}

// EmitDidxParts externally sorts and deduplicates every piece digest and emits
// one or more sorted .didx parts (each bounded at maxEntries entries, <= 64 MiB).
func (s *sealedBackupSpill) EmitDidxParts(maxEntries int, emit func(partNum int, didxBytes []byte) error) error {
	if maxEntries < 1 {
		maxEntries = maxSealedDidxEntriesPerPart
	}
	var (
		entries []chunkfmt.DynamicEntry
		endOff  uint64
		partNum int
	)
	flushPart := func() error {
		partNum++
		raw, err := encodeDynamicIndex(entries)
		if err != nil {
			return err
		}
		entries = entries[:0]
		endOff = 0
		return emit(partNum, raw)
	}
	err := s.pieceSizes.MergeUnique(func(dig [32]byte, sealedSize uint64) error {
		endOff += sealedSize
		entries = append(entries, chunkfmt.DynamicEntry{EndOffset: endOff, Digest: dig})
		if len(entries) >= maxEntries {
			return flushPart()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(entries) > 0 || partNum == 0 {
		if err := flushPart(); err != nil {
			return err
		}
	}
	return nil
}

func (s *sealedBackupSpill) Close() error {
	if s == nil {
		return nil
	}
	if s.piecesFile != nil {
		_ = s.piecesFile.Close()
	}
	if s.filesFile != nil {
		_ = s.filesFile.Close()
	}
	if s.metaFile != nil {
		_ = s.metaFile.Close()
	}
	if s.hardMetaFile != nil {
		_ = s.hardMetaFile.Close()
	}
	if s.hardByInode != nil {
		_ = s.hardByInode.Close()
	}
	if s.pieceSizes != nil {
		_ = s.pieceSizes.Close()
	}
	if s.pathCheck != nil {
		_ = s.pathCheck.Close()
	}
	if s.dir != "" {
		err := os.RemoveAll(s.dir)
		s.dir = ""
		return err
	}
	return nil
}

// AddHardLinkMeta spills a multi-link file's metadata entry and (dev, ino, seq, sum, path)
// identity to disk so hard links across millions of files settle in O(1) RAM.
func (s *sealedBackupSpill) AddHardLinkMeta(e metaEntry, fid fileID, sum [32]byte) error {
	if s.hardMetaFile == nil {
		hardPath := filepath.Join(s.dir, "hard_meta.tmp")
		f, err := os.Create(hardPath)
		if err != nil {
			return err
		}
		sorter, err := newStrPairSorter(s.dir)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(hardPath)
			return err
		}
		s.hardMetaFile = f
		s.hardMetaBW = bufio.NewWriterSize(f, 64<<10)
		s.hardByInode = sorter
	}
	raw, err := marshalNoEscapeHTML(e.toWire())
	if err != nil {
		return err
	}
	if len(raw) > maxMetaLine {
		return errMetaTooLarge
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := s.hardMetaBW.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := s.hardMetaBW.Write(raw); err != nil {
		return err
	}

	seq := uint64(s.hardCount)
	var k1 [24]byte
	binary.BigEndian.PutUint64(k1[0:8], fid.dev)
	binary.BigEndian.PutUint64(k1[8:16], fid.ino)
	binary.BigEndian.PutUint64(k1[16:24], seq)

	k2 := make([]byte, 32+len(e.Path))
	copy(k2[0:32], sum[:])
	copy(k2[32:], e.Path)

	if err := s.hardByInode.Add(string(k1[:]), string(k2), seq); err != nil {
		return err
	}
	s.hardCount++
	return nil
}

// SettleHardLinks resolves all spilled multi-link files by (dev, ino) in
// bounded memory, marking each follower whose content SHA-256 matches its
// first-seen leader with e.Hard = leaderPath, then emits every entry to emit.
func (s *sealedBackupSpill) SettleHardLinks(emit func(metaEntry) error) error {
	if s.hardCount == 0 {
		return nil
	}
	if err := s.hardMetaBW.Flush(); err != nil {
		return err
	}

	bySeq, err := newStrPairSorter(s.dir)
	if err != nil {
		return err
	}
	defer bySeq.Close()

	var (
		haveLead  bool
		leadDev   uint64
		leadIno   uint64
		leadSum   string
		leadPath  string
		seqKeyBuf [8]byte
	)
	if err := s.hardByInode.Merge(func(k1, k2 string, seq uint64) error {
		if len(k1) != 24 || len(k2) < 32 {
			return fmt.Errorf("corrupt hard-link spill record")
		}
		dev := binary.BigEndian.Uint64([]byte(k1[0:8]))
		ino := binary.BigEndian.Uint64([]byte(k1[8:16]))
		sum := k2[0:32]
		p := k2[32:]
		if !haveLead || dev != leadDev || ino != leadIno {
			haveLead = true
			leadDev, leadIno = dev, ino
			leadSum, leadPath = sum, p
			return nil
		}
		if sum == leadSum && p != leadPath {
			binary.BigEndian.PutUint64(seqKeyBuf[:], seq)
			return bySeq.Add(string(seqKeyBuf[:]), leadPath, seq)
		}
		return nil
	}); err != nil {
		return err
	}
	_ = s.hardByInode.Close()
	s.hardByInode = nil

	// Persist sorted (seq -> leaderPath) so we can stream-join against hard_meta.tmp.
	assignPath := filepath.Join(s.dir, "hard_assign.tmp")
	af, err := os.Create(assignPath)
	if err != nil {
		return err
	}
	defer os.Remove(assignPath)
	abw := bufio.NewWriterSize(af, 64<<10)
	if err := bySeq.Merge(func(k1, k2 string, seq uint64) error {
		return writeStrPairRec(abw, strPairRec{k1: k1, k2: k2, val: seq})
	}); err != nil {
		_ = af.Close()
		return err
	}
	if err := abw.Flush(); err != nil {
		_ = af.Close()
		return err
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		_ = af.Close()
		return err
	}
	abr := bufio.NewReaderSize(af, 64<<10)
	var aScratch []byte
	nextAssign, haveAssign, err := readStrPairRec(abr, &aScratch)
	if err != nil {
		_ = af.Close()
		return err
	}

	if _, err := s.hardMetaFile.Seek(0, io.SeekStart); err != nil {
		_ = af.Close()
		return err
	}
	mbr := bufio.NewReaderSize(s.hardMetaFile, 64<<10)
	var mScratch []byte
	for seq := int64(0); seq < s.hardCount; seq++ {
		e, rerr := readSpilledMetaSeq(mbr, &mScratch)
		if rerr != nil {
			_ = af.Close()
			return rerr
		}
		for haveAssign && nextAssign.val < uint64(seq) {
			nextAssign, haveAssign, err = readStrPairRec(abr, &aScratch)
			if err != nil {
				_ = af.Close()
				return err
			}
		}
		if haveAssign && nextAssign.val == uint64(seq) {
			e.Hard = nextAssign.k2
		}
		if err := emit(e); err != nil {
			_ = af.Close()
			return err
		}
	}
	_ = af.Close()
	_ = s.hardMetaFile.Close()
	s.hardMetaFile = nil
	s.hardMetaBW = nil
	return nil
}

// ValidateAndDedupeDirs validates the spilled backup tree in O(1) RAM and
// removes duplicate kindDir metadata records produced when multiple sources
// share a directory name (keeping the first record). Conflicting kinds or
// duplicate files/links are rejected.
func (s *sealedBackupSpill) ValidateAndDedupeDirs(rec *metaRecorder) error {
	dupSeqs, err := newUint64PairSorter(s.dir)
	if err != nil {
		return err
	}
	defer dupSeqs.Close()

	type nonDirPrefix struct {
		path string
		kind byte
	}
	var (
		prevPath     string
		havePrev     bool
		prevHasFile  bool
		prevHasMeta  bool
		prevMetaKind byte
		nonDirs      []nonDirPrefix
		dupDirCount  int64
	)

	if err := s.pathCheck.Merge(func(p string, kind byte, metaSeq uint64) error {
		for len(nonDirs) > 0 {
			top := nonDirs[len(nonDirs)-1]
			if strings.HasPrefix(p, top.path+"/") {
				return fmt.Errorf("%q is a %s in the backup but holds %q", top.path, pathKindLabel(top.kind), p)
			}
			if p == top.path {
				break
			}
			if !strings.HasPrefix(p, top.path) {
				nonDirs = nonDirs[:len(nonDirs)-1]
			} else if len(p) > len(top.path) && p[len(top.path)] > '/' {
				nonDirs = nonDirs[:len(nonDirs)-1]
			} else {
				break
			}
		}

		if havePrev && p == prevPath {
			switch kind {
			case pathKindFile:
				if prevHasFile {
					return fmt.Errorf("%q is in the backup twice", p)
				}
				if prevHasMeta && prevMetaKind != pathKindMetaFile {
					return fmt.Errorf("%q is in the backup as both a %s and a file", p, pathKindLabel(prevMetaKind))
				}
				prevHasFile = true
			case pathKindMetaFile:
				if prevHasMeta {
					if prevMetaKind == pathKindMetaFile {
						return fmt.Errorf("metadata: %q is listed twice", p)
					}
					return fmt.Errorf("%q is in the backup as both a %s and a file", p, pathKindLabel(prevMetaKind))
				}
				prevHasMeta = true
				prevMetaKind = kind
			case pathKindDir:
				if prevHasFile {
					return fmt.Errorf("%q is in the backup as both a file and a folder", p)
				}
				if prevHasMeta {
					if prevMetaKind == pathKindDir {
						// Multiple sources sharing a folder name keep only the first record.
						dupDirCount++
						return dupSeqs.Add(metaSeq, 0)
					}
					return fmt.Errorf("%q is in the backup as both a %s and a folder", p, pathKindLabel(prevMetaKind))
				}
				prevHasMeta = true
				prevMetaKind = kind
			case pathKindLink:
				if prevHasFile {
					return fmt.Errorf("%q is in the backup as both a file and a symbolic link", p)
				}
				if prevHasMeta {
					if prevMetaKind == pathKindLink {
						return fmt.Errorf("metadata: %q is listed twice", p)
					}
					return fmt.Errorf("%q is in the backup as both a %s and a symbolic link", p, pathKindLabel(prevMetaKind))
				}
				prevHasMeta = true
				prevMetaKind = kind
			}
			return nil
		}

		prevPath = p
		havePrev = true
		prevHasFile = kind == pathKindFile
		prevHasMeta = kind != pathKindFile
		prevMetaKind = kind
		if kind == pathKindFile || kind == pathKindLink {
			nonDirs = append(nonDirs, nonDirPrefix{path: p, kind: kind})
		}
		return nil
	}); err != nil {
		return err
	}

	if dupDirCount == 0 {
		return nil
	}

	// Stream-compact meta.tmp skipping duplicate kindDir sequence numbers.
	if err := s.metaBW.Flush(); err != nil {
		return err
	}
	if _, err := s.metaFile.Seek(0, io.SeekStart); err != nil {
		return err
	}

	skipPath := filepath.Join(s.dir, "dup_dir_seqs.tmp")
	sf, err := os.Create(skipPath)
	if err != nil {
		return err
	}
	defer os.Remove(skipPath)
	sbw := bufio.NewWriterSize(sf, 64<<10)
	var b8 [8]byte
	if err := dupSeqs.Merge(func(seq, _ uint64) error {
		binary.LittleEndian.PutUint64(b8[:], seq)
		_, werr := sbw.Write(b8[:])
		return werr
	}); err != nil {
		_ = sf.Close()
		return err
	}
	if err := sbw.Flush(); err != nil {
		_ = sf.Close()
		return err
	}
	if _, err := sf.Seek(0, io.SeekStart); err != nil {
		_ = sf.Close()
		return err
	}
	sbr := bufio.NewReaderSize(sf, 64<<10)
	readNextSkip := func() (uint64, bool, error) {
		_, rerr := io.ReadFull(sbr, b8[:])
		if rerr == io.EOF {
			return 0, false, nil
		}
		if rerr != nil {
			return 0, false, rerr
		}
		return binary.LittleEndian.Uint64(b8[:]), true, nil
	}
	nextSkip, haveSkip, err := readNextSkip()
	if err != nil {
		_ = sf.Close()
		return err
	}

	dedupPath := filepath.Join(s.dir, "meta.dedup.tmp")
	df, err := os.Create(dedupPath)
	if err != nil {
		_ = sf.Close()
		return err
	}
	dbw := bufio.NewWriterSize(df, 64<<10)
	mbr := bufio.NewReaderSize(s.metaFile, 64<<10)
	var lenBuf [4]byte
	var scratch []byte
	var kept int64
	for seq := int64(0); seq < s.metaCount; seq++ {
		if _, rerr := io.ReadFull(mbr, lenBuf[:]); rerr != nil {
			_ = sf.Close()
			_ = df.Close()
			return rerr
		}
		mLenU := binary.LittleEndian.Uint32(lenBuf[:])
		if mLenU > uint32(maxMetaLine) {
			_ = sf.Close()
			_ = df.Close()
			return errMetaTooLarge
		}
		mLen := int(mLenU)
		if cap(scratch) < mLen {
			scratch = make([]byte, mLen)
		}
		mBytes := scratch[:mLen]
		if _, rerr := io.ReadFull(mbr, mBytes); rerr != nil {
			_ = sf.Close()
			_ = df.Close()
			return rerr
		}
		for haveSkip && nextSkip < uint64(seq) {
			nextSkip, haveSkip, err = readNextSkip()
			if err != nil {
				_ = sf.Close()
				_ = df.Close()
				return err
			}
		}
		if haveSkip && nextSkip == uint64(seq) {
			continue
		}
		if _, werr := dbw.Write(lenBuf[:]); werr != nil {
			_ = sf.Close()
			_ = df.Close()
			return werr
		}
		if _, werr := dbw.Write(mBytes); werr != nil {
			_ = sf.Close()
			_ = df.Close()
			return werr
		}
		kept++
	}
	_ = sf.Close()
	if err := dbw.Flush(); err != nil {
		_ = df.Close()
		return err
	}
	oldName := s.metaFile.Name()
	_ = s.metaFile.Close()
	_ = os.Remove(oldName)
	s.metaFile = df
	s.metaBW = dbw
	s.metaCount = kept
	if rec != nil {
		rec.dirs -= int(dupDirCount)
		if rec.dirs < 0 {
			rec.dirs = 0
		}
	}
	return nil
}
