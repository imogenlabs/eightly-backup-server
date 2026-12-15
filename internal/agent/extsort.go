package agent

import (
	"bufio"
	"bytes"
	"container/heap"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

// Tunable run-buffer sizes (lowered in tests to exercise multi-run disk spills).
var (
	pieceSortRunCap  = 131_072 // 131,072 * 40 B ≈ 5 MiB per in-memory run
	pathSortRunBytes = 8 << 20 // 8 MiB per in-memory path run
)

const extSortMaxFanIn = 64

// ---------------------------------------------------------------------------
// 1. Fixed-width (32-byte digest + 8-byte uint64) external merge-sorter
// ---------------------------------------------------------------------------

type pieceDigestRec struct {
	digest [32]byte
	val    uint64
}

type pieceDigestSorter struct {
	dir  string
	buf  []pieceDigestRec
	runs []string
}

func newPieceDigestSorter(tempDir string) (*pieceDigestSorter, error) {
	dir, err := os.MkdirTemp(tempDir, "ebs-psort-*")
	if err != nil {
		return nil, err
	}
	return &pieceDigestSorter{dir: dir}, nil
}

func (s *pieceDigestSorter) Add(digest [32]byte, val uint64) error {
	s.buf = append(s.buf, pieceDigestRec{digest: digest, val: val})
	if len(s.buf) >= pieceSortRunCap {
		return s.flushRun()
	}
	return nil
}

func (s *pieceDigestSorter) flushRun() error {
	if len(s.buf) == 0 {
		return nil
	}
	sort.Slice(s.buf, func(i, j int) bool {
		return bytes.Compare(s.buf[i].digest[:], s.buf[j].digest[:]) < 0
	})
	f, err := os.CreateTemp(s.dir, "run-*.bin")
	if err != nil {
		return err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	var raw [40]byte
	var prev [32]byte
	havePrev := false
	for _, r := range s.buf {
		if havePrev && r.digest == prev {
			continue
		}
		prev = r.digest
		havePrev = true
		copy(raw[0:32], r.digest[:])
		binary.LittleEndian.PutUint64(raw[32:40], r.val)
		if _, err := bw.Write(raw[:]); err != nil {
			_ = f.Close()
			_ = os.Remove(name)
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	s.runs = append(s.runs, name)
	s.buf = s.buf[:0]
	return nil
}

func (s *pieceDigestSorter) MergeUnique(emit func(digest [32]byte, val uint64) error) error {
	if len(s.runs) == 0 {
		sort.Slice(s.buf, func(i, j int) bool {
			return bytes.Compare(s.buf[i].digest[:], s.buf[j].digest[:]) < 0
		})
		var prev [32]byte
		havePrev := false
		for _, r := range s.buf {
			if havePrev && r.digest == prev {
				continue
			}
			prev = r.digest
			havePrev = true
			if err := emit(r.digest, r.val); err != nil {
				return err
			}
		}
		return nil
	}
	if err := s.flushRun(); err != nil {
		return err
	}
	// Collapse runs in passes of extSortMaxFanIn so open file count stays bounded.
	for len(s.runs) > extSortMaxFanIn {
		batch := s.runs[:extSortMaxFanIn]
		merged, err := s.mergeRunBatchToFile(batch)
		if err != nil {
			return err
		}
		for _, p := range batch {
			_ = os.Remove(p)
		}
		s.runs = append(s.runs[extSortMaxFanIn:], merged)
	}
	return mergePieceRuns(s.runs, emit)
}

func (s *pieceDigestSorter) mergeRunBatchToFile(paths []string) (string, error) {
	f, err := os.CreateTemp(s.dir, "mrun-*.bin")
	if err != nil {
		return "", err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	var raw [40]byte
	err = mergePieceRuns(paths, func(digest [32]byte, val uint64) error {
		copy(raw[0:32], digest[:])
		binary.LittleEndian.PutUint64(raw[32:40], val)
		_, werr := bw.Write(raw[:])
		return werr
	})
	if err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (s *pieceDigestSorter) Close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	err := os.RemoveAll(s.dir)
	s.dir = ""
	s.buf = nil
	s.runs = nil
	return err
}

type pieceRunReader struct {
	f   *os.File
	br  *bufio.Reader
	cur pieceDigestRec
}

func (r *pieceRunReader) next() (bool, error) {
	var raw [40]byte
	_, err := io.ReadFull(r.br, raw[:])
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	copy(r.cur.digest[:], raw[0:32])
	r.cur.val = binary.LittleEndian.Uint64(raw[32:40])
	return true, nil
}

type pieceRunHeap []*pieceRunReader

func (h pieceRunHeap) Len() int { return len(h) }
func (h pieceRunHeap) Less(i, j int) bool {
	return bytes.Compare(h[i].cur.digest[:], h[j].cur.digest[:]) < 0
}
func (h pieceRunHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *pieceRunHeap) Push(x any)   { *h = append(*h, x.(*pieceRunReader)) }
func (h *pieceRunHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

func mergePieceRuns(paths []string, emit func(digest [32]byte, val uint64) error) error {
	readers := make([]*pieceRunReader, 0, len(paths))
	defer func() {
		for _, r := range readers {
			_ = r.f.Close()
		}
	}()
	h := &pieceRunHeap{}
	heap.Init(h)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		rr := &pieceRunReader{f: f, br: bufio.NewReaderSize(f, 8<<10)}
		readers = append(readers, rr)
		ok, err := rr.next()
		if err != nil {
			return err
		}
		if ok {
			heap.Push(h, rr)
		}
	}
	var prev [32]byte
	havePrev := false
	for h.Len() > 0 {
		rr := heap.Pop(h).(*pieceRunReader)
		rec := rr.cur
		if !havePrev || rec.digest != prev {
			prev = rec.digest
			havePrev = true
			if err := emit(rec.digest, rec.val); err != nil {
				return err
			}
		}
		ok, err := rr.next()
		if err != nil {
			return err
		}
		if ok {
			heap.Push(h, rr)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 2. Variable-length (path, kind, extra uint64) external merge-sorter
// ---------------------------------------------------------------------------

const (
	pathKindFile         byte = 1 // regular file from archive file list
	pathKindDir          byte = 2 // directory from metadata
	pathKindLink         byte = 3 // symlink from metadata
	pathKindMetaFile     byte = 4 // file metadata entry (allowed alongside pathKindFile)
	pathKindHardFollower byte = 5 // auxiliary marker: path is a hard-link follower (e.Hard != "")
	pathKindHardTarget   byte = 6 // auxiliary marker: path is referenced as e.Hard target
	pathKindSkippedLink  byte = 7 // symlink skipped on Windows: still enforces path uniqueness/non-collision
)

type pathRec struct {
	path string
	kind byte
	val  uint64 // optional payload (e.g. file size for sorted ListStream)
}

type pathKindSorter struct {
	dir         string
	buf         []pathRec
	bufBytes    int
	runs        []string
	byDepth     bool // if true, sort by (slash-depth asc, path, kind)
	byDepthDesc bool // if true, sort by (slash-depth desc, path, kind)
}

func newPathKindSorter(tempDir string) (*pathKindSorter, error) {
	dir, err := os.MkdirTemp(tempDir, "ebs-pathsort-*")
	if err != nil {
		return nil, err
	}
	return &pathKindSorter{dir: dir}, nil
}

func newDepthPathSorter(tempDir string) (*pathKindSorter, error) {
	s, err := newPathKindSorter(tempDir)
	if err != nil {
		return nil, err
	}
	s.byDepth = true
	return s, nil
}

func newDepthDescPathSorter(tempDir string) (*pathKindSorter, error) {
	s, err := newPathKindSorter(tempDir)
	if err != nil {
		return nil, err
	}
	s.byDepthDesc = true
	return s, nil
}

func (s *pathKindSorter) less(a, b pathRec) bool {
	if s.byDepth {
		da, db := strings.Count(a.path, "/"), strings.Count(b.path, "/")
		if da != db {
			return da < db
		}
	} else if s.byDepthDesc {
		da, db := strings.Count(a.path, "/"), strings.Count(b.path, "/")
		if da != db {
			return da > db
		}
	}
	if a.path != b.path {
		return a.path < b.path
	}
	if a.kind != b.kind {
		return a.kind < b.kind
	}
	return a.val < b.val
}

func (s *pathKindSorter) Add(p string, kind byte) error {
	return s.AddVal(p, kind, 0)
}

func (s *pathKindSorter) AddVal(p string, kind byte, val uint64) error {
	s.buf = append(s.buf, pathRec{path: p, kind: kind, val: val})
	s.bufBytes += len(p) + 32
	if s.bufBytes >= pathSortRunBytes {
		return s.flushRun()
	}
	return nil
}

func writePathRec(w io.Writer, r pathRec) error {
	var hdr [13]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(r.path)))
	hdr[4] = r.kind
	binary.LittleEndian.PutUint64(hdr[5:13], r.val)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := io.WriteString(w, r.path)
	return err
}

func readPathRec(br *bufio.Reader, scratch *[]byte) (pathRec, bool, error) {
	var hdr [13]byte
	_, err := io.ReadFull(br, hdr[:])
	if err == io.EOF {
		return pathRec{}, false, nil
	}
	if err != nil {
		return pathRec{}, false, err
	}
	nU := binary.LittleEndian.Uint32(hdr[0:4])
	if nU > uint32(maxSealedPathBytes) {
		return pathRec{}, false, fmt.Errorf("external sort path length %d exceeds limit", nU)
	}
	n := int(nU)
	if cap(*scratch) < n {
		*scratch = make([]byte, n)
	}
	buf := (*scratch)[:n]
	if _, err := io.ReadFull(br, buf); err != nil {
		return pathRec{}, false, err
	}
	return pathRec{
		path: string(buf),
		kind: hdr[4],
		val:  binary.LittleEndian.Uint64(hdr[5:13]),
	}, true, nil
}

func (s *pathKindSorter) flushRun() error {
	if len(s.buf) == 0 {
		return nil
	}
	sort.Slice(s.buf, func(i, j int) bool { return s.less(s.buf[i], s.buf[j]) })
	f, err := os.CreateTemp(s.dir, "prun-*.bin")
	if err != nil {
		return err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	for _, r := range s.buf {
		if err := writePathRec(bw, r); err != nil {
			_ = f.Close()
			_ = os.Remove(name)
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	s.runs = append(s.runs, name)
	clear(s.buf)
	s.buf = s.buf[:0]
	s.bufBytes = 0
	return nil
}

func (s *pathKindSorter) Merge(emit func(p string, kind byte, val uint64) error) error {
	if len(s.runs) == 0 {
		sort.Slice(s.buf, func(i, j int) bool { return s.less(s.buf[i], s.buf[j]) })
		for _, r := range s.buf {
			if err := emit(r.path, r.kind, r.val); err != nil {
				return err
			}
		}
		return nil
	}
	if err := s.flushRun(); err != nil {
		return err
	}
	for len(s.runs) > extSortMaxFanIn {
		batch := s.runs[:extSortMaxFanIn]
		merged, err := s.mergeBatchToFile(batch)
		if err != nil {
			return err
		}
		for _, p := range batch {
			_ = os.Remove(p)
		}
		s.runs = append(s.runs[extSortMaxFanIn:], merged)
	}
	return mergePathRuns(s.runs, s.less, emit)
}

func (s *pathKindSorter) mergeBatchToFile(paths []string) (string, error) {
	f, err := os.CreateTemp(s.dir, "mprun-*.bin")
	if err != nil {
		return "", err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	err = mergePathRuns(paths, s.less, func(p string, kind byte, val uint64) error {
		return writePathRec(bw, pathRec{path: p, kind: kind, val: val})
	})
	if err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (s *pathKindSorter) Close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	err := os.RemoveAll(s.dir)
	s.dir = ""
	s.buf = nil
	s.runs = nil
	return err
}

type pathRunReader struct {
	f       *os.File
	br      *bufio.Reader
	scratch []byte
	cur     pathRec
}

type pathRunHeap struct {
	items []*pathRunReader
	less  func(a, b pathRec) bool
}

func (h pathRunHeap) Len() int           { return len(h.items) }
func (h pathRunHeap) Less(i, j int) bool { return h.less(h.items[i].cur, h.items[j].cur) }
func (h pathRunHeap) Swap(i, j int)      { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *pathRunHeap) Push(x any)        { h.items = append(h.items, x.(*pathRunReader)) }
func (h *pathRunHeap) Pop() any {
	n := len(h.items)
	item := h.items[n-1]
	h.items[n-1] = nil
	h.items = h.items[:n-1]
	return item
}

func mergePathRuns(paths []string, less func(a, b pathRec) bool, emit func(p string, kind byte, val uint64) error) error {
	readers := make([]*pathRunReader, 0, len(paths))
	defer func() {
		for _, r := range readers {
			_ = r.f.Close()
		}
	}()
	h := &pathRunHeap{less: less}
	heap.Init(h)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		rr := &pathRunReader{f: f, br: bufio.NewReaderSize(f, 8<<10)}
		readers = append(readers, rr)
		rec, ok, err := readPathRec(rr.br, &rr.scratch)
		if err != nil {
			return err
		}
		if ok {
			rr.cur = rec
			heap.Push(h, rr)
		}
	}
	for h.Len() > 0 {
		rr := heap.Pop(h).(*pathRunReader)
		rec := rr.cur
		if err := emit(rec.path, rec.kind, rec.val); err != nil {
			return err
		}
		next, ok, err := readPathRec(rr.br, &rr.scratch)
		if err != nil {
			return err
		}
		if ok {
			rr.cur = next
			heap.Push(h, rr)
		}
	}
	return nil
}

func pathKindLabel(k byte) string {
	switch k {
	case pathKindDir:
		return "folder"
	case pathKindLink, pathKindSkippedLink:
		return "symbolic link"
	default:
		return "file"
	}
}

type treeValidationResult struct {
	metaProblemCount     int64
	hasMultiHopHardLinks bool
}

// validateSortedTree checks in one streaming pass over s (sorted by path) that:
//   - no file path appears twice
//   - no metadata path appears twice
//   - no path is both a file and a dir/link (or dir and link)
//   - no file or symbolic link acts as an ancestor directory of another item
//   - every hard-link follower has file contents and every hard-link target is a file with metadata
func validateSortedTree(s *pathKindSorter) error {
	_, err := validateSortedTreeDetailed(s, nil)
	return err
}

func validateSortedTreeDetailed(s *pathKindSorter, onFileMeta func(fileIdx, metaOff uint64) error) (treeValidationResult, error) {
	return validateSortedTreeWithMetaCheck(s, true, onFileMeta, nil)
}

func validateSortedTreeWithMetaCheck(s *pathKindSorter, checkMetaMatch bool, onFileMeta func(fileIdx, metaOff uint64) error, onMetaProblem func(msg string)) (treeValidationResult, error) {
	type nonDirPrefix struct {
		path string
		kind byte
	}
	var (
		res             treeValidationResult
		prevPath        string
		havePrev        bool
		prevHasFile     bool
		prevFileIdx     uint64
		prevHasMeta     bool
		prevMetaKind    byte
		prevMetaOff     uint64
		prevHasFollower bool
		prevHasTarget   bool
		nonDirs         []nonDirPrefix
	)
	flushGroup := func() error {
		if !havePrev {
			return nil
		}
		hasMetaFile := prevHasMeta && prevMetaKind == pathKindMetaFile
		if checkMetaMatch {
			if prevHasFile && !hasMetaFile {
				res.metaProblemCount++
				if onMetaProblem != nil {
					onMetaProblem(fmt.Sprintf("%s is in the backup but missing from the folder and permission list", prevPath))
				}
			}
			if hasMetaFile && !prevHasFile {
				res.metaProblemCount++
				if onMetaProblem != nil {
					onMetaProblem(fmt.Sprintf("%s is in the folder and permission list but has no file in the backup", prevPath))
				}
			}
		}
		if prevHasFile && hasMetaFile && onFileMeta != nil {
			if err := onFileMeta(prevFileIdx, prevMetaOff); err != nil {
				return err
			}
		}
		if prevHasFollower && !prevHasFile {
			return fmt.Errorf("%q is a hard link but has no contents in the backup", prevPath)
		}
		if prevHasTarget && !(prevHasFile && hasMetaFile) {
			return fmt.Errorf("hard link target %q is not a file in the backup", prevPath)
		}
		if prevHasFollower && prevHasTarget {
			res.hasMultiHopHardLinks = true
		}
		return nil
	}

	err := s.Merge(func(p string, kind byte, val uint64) error {
		isAux := kind == pathKindHardFollower || kind == pathKindHardTarget

		if !isAux {
			// Pop any non-directory prefix that is no longer an ancestor of p.
			for len(nonDirs) > 0 {
				top := nonDirs[len(nonDirs)-1]
				if strings.HasPrefix(p, top.path+"/") {
					return fmt.Errorf("%q is a %s in the backup but holds %q", top.path, pathKindLabel(top.kind), p)
				}
				if p == top.path {
					break
				}
				// Because '/' (0x2f) is less than most filename bytes, only pop once p
				// is lexicographically past top.path+"/" (i.e. doesn't share prefix top.path).
				if !strings.HasPrefix(p, top.path) {
					nonDirs = nonDirs[:len(nonDirs)-1]
				} else {
					// p starts with top.path but next char is not '/' (e.g. "a" vs "a-b"):
					// wait to see if a later entry has "a/..."; '/' is 0x2f, '-' is 0x2d < '/'.
					// If next byte > '/', no future entry can start with top.path + "/".
					if len(p) > len(top.path) && p[len(top.path)] > '/' {
						nonDirs = nonDirs[:len(nonDirs)-1]
					} else {
						break
					}
				}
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
				prevFileIdx = val
				nonDirs = append(nonDirs, nonDirPrefix{path: p, kind: pathKindFile})
			case pathKindMetaFile:
				if prevHasMeta {
					return fmt.Errorf("metadata: %q is listed twice", p)
				}
				prevHasMeta = true
				prevMetaKind = kind
				prevMetaOff = val
			case pathKindDir, pathKindLink, pathKindSkippedLink:
				if prevHasMeta {
					if prevMetaKind == kind || (prevMetaKind == pathKindLink && kind == pathKindSkippedLink) || (prevMetaKind == pathKindSkippedLink && kind == pathKindLink) {
						return fmt.Errorf("metadata: %q is listed twice", p)
					}
					return fmt.Errorf("%q is in the backup as both a %s and a %s", p, pathKindLabel(prevMetaKind), pathKindLabel(kind))
				}
				if prevHasFile {
					return fmt.Errorf("%q is in the backup as both a file and a %s", p, pathKindLabel(kind))
				}
				prevHasMeta = true
				prevMetaKind = kind
				prevMetaOff = val
				if kind == pathKindLink {
					nonDirs = append(nonDirs, nonDirPrefix{path: p, kind: pathKindLink})
				}
			case pathKindHardFollower:
				prevHasFollower = true
			case pathKindHardTarget:
				prevHasTarget = true
			}
			return nil
		}

		if err := flushGroup(); err != nil {
			return err
		}

		prevPath = p
		havePrev = true
		prevHasFile = kind == pathKindFile
		prevFileIdx = 0
		if prevHasFile {
			prevFileIdx = val
		}
		prevHasMeta = !isAux && kind != pathKindFile
		prevMetaKind = 0
		prevMetaOff = 0
		if prevHasMeta {
			prevMetaKind = kind
			prevMetaOff = val
		}
		prevHasFollower = kind == pathKindHardFollower
		prevHasTarget = kind == pathKindHardTarget
		if kind == pathKindFile || kind == pathKindLink {
			nonDirs = append(nonDirs, nonDirPrefix{path: p, kind: kind})
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	if err := flushGroup(); err != nil {
		return res, err
	}
	return res, nil
}

// collectParentDirs adds every ancestor folder of p to sorter (used when
// building the folder creation list for streaming restore).
func addParentDirs(p string, emit func(dir string) error) error {
	for dir := path.Dir(p); dir != "." && dir != "/"; dir = path.Dir(dir) {
		if err := emit(dir); err != nil {
			return err
		}
	}
	return nil
}
