package agent

import (
	"bufio"
	"container/heap"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
)

// ---------------------------------------------------------------------------
// 1. Fixed-width (uint64 key, uint64 val) external merge-sorter
// ---------------------------------------------------------------------------

type uint64Pair struct {
	key uint64
	val uint64
}

type uint64PairSorter struct {
	dir  string
	buf  []uint64Pair
	runs []string
}

func newUint64PairSorter(tempDir string) (*uint64PairSorter, error) {
	dir, err := os.MkdirTemp(tempDir, "ebs-u64sort-*")
	if err != nil {
		return nil, err
	}
	return &uint64PairSorter{dir: dir}, nil
}

func (s *uint64PairSorter) Add(key, val uint64) error {
	s.buf = append(s.buf, uint64Pair{key: key, val: val})
	if len(s.buf) >= pieceSortRunCap {
		return s.flushRun()
	}
	return nil
}

func (s *uint64PairSorter) flushRun() error {
	if len(s.buf) == 0 {
		return nil
	}
	sort.Slice(s.buf, func(i, j int) bool {
		if s.buf[i].key != s.buf[j].key {
			return s.buf[i].key < s.buf[j].key
		}
		return s.buf[i].val < s.buf[j].val
	})
	f, err := os.CreateTemp(s.dir, "u64run-*.bin")
	if err != nil {
		return err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	var raw [16]byte
	for _, r := range s.buf {
		binary.LittleEndian.PutUint64(raw[0:8], r.key)
		binary.LittleEndian.PutUint64(raw[8:16], r.val)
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

func (s *uint64PairSorter) Merge(emit func(key, val uint64) error) error {
	if len(s.runs) == 0 {
		sort.Slice(s.buf, func(i, j int) bool {
			if s.buf[i].key != s.buf[j].key {
				return s.buf[i].key < s.buf[j].key
			}
			return s.buf[i].val < s.buf[j].val
		})
		for _, r := range s.buf {
			if err := emit(r.key, r.val); err != nil {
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
	return mergeUint64Runs(s.runs, emit)
}

func (s *uint64PairSorter) mergeBatchToFile(paths []string) (string, error) {
	f, err := os.CreateTemp(s.dir, "mu64run-*.bin")
	if err != nil {
		return "", err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	var raw [16]byte
	err = mergeUint64Runs(paths, func(k, v uint64) error {
		binary.LittleEndian.PutUint64(raw[0:8], k)
		binary.LittleEndian.PutUint64(raw[8:16], v)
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

func (s *uint64PairSorter) Close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	err := os.RemoveAll(s.dir)
	s.dir = ""
	s.buf = nil
	s.runs = nil
	return err
}

type uint64RunReader struct {
	f   *os.File
	br  *bufio.Reader
	cur uint64Pair
}

func (r *uint64RunReader) next() (bool, error) {
	var raw [16]byte
	_, err := io.ReadFull(r.br, raw[:])
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	r.cur = uint64Pair{
		key: binary.LittleEndian.Uint64(raw[0:8]),
		val: binary.LittleEndian.Uint64(raw[8:16]),
	}
	return true, nil
}

type uint64RunHeap []*uint64RunReader

func (h uint64RunHeap) Len() int { return len(h) }
func (h uint64RunHeap) Less(i, j int) bool {
	if h[i].cur.key != h[j].cur.key {
		return h[i].cur.key < h[j].cur.key
	}
	return h[i].cur.val < h[j].cur.val
}
func (h uint64RunHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *uint64RunHeap) Push(x any)   { *h = append(*h, x.(*uint64RunReader)) }
func (h *uint64RunHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

func mergeUint64Runs(paths []string, emit func(key, val uint64) error) error {
	readers := make([]*uint64RunReader, 0, len(paths))
	defer func() {
		for _, r := range readers {
			_ = r.f.Close()
		}
	}()
	h := &uint64RunHeap{}
	heap.Init(h)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		rr := &uint64RunReader{f: f, br: bufio.NewReaderSize(f, 8<<10)}
		readers = append(readers, rr)
		ok, err := rr.next()
		if err != nil {
			return err
		}
		if ok {
			heap.Push(h, rr)
		}
	}
	for h.Len() > 0 {
		rr := heap.Pop(h).(*uint64RunReader)
		rec := rr.cur
		if err := emit(rec.key, rec.val); err != nil {
			return err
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
// 2. Variable-length (k1 string, k2 string, val uint64) external merge-sorter
// ---------------------------------------------------------------------------

type strPairRec struct {
	k1  string
	k2  string
	val uint64
}

type strPairSorter struct {
	dir      string
	buf      []strPairRec
	bufBytes int
	runs     []string
}

func newStrPairSorter(tempDir string) (*strPairSorter, error) {
	dir, err := os.MkdirTemp(tempDir, "ebs-spsort-*")
	if err != nil {
		return nil, err
	}
	return &strPairSorter{dir: dir}, nil
}

func strPairLess(a, b strPairRec) bool {
	if a.k1 != b.k1 {
		return a.k1 < b.k1
	}
	if a.k2 != b.k2 {
		return a.k2 < b.k2
	}
	return a.val < b.val
}

func (s *strPairSorter) Add(k1, k2 string, val uint64) error {
	s.buf = append(s.buf, strPairRec{k1: k1, k2: k2, val: val})
	s.bufBytes += len(k1) + len(k2) + 40
	if s.bufBytes >= pathSortRunBytes {
		return s.flushRun()
	}
	return nil
}

func writeStrPairRec(w io.Writer, r strPairRec) error {
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(r.k1)))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(r.k2)))
	binary.LittleEndian.PutUint64(hdr[8:16], r.val)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(w, r.k1); err != nil {
		return err
	}
	_, err := io.WriteString(w, r.k2)
	return err
}

func readStrPairRec(br *bufio.Reader, scratch *[]byte) (strPairRec, bool, error) {
	var hdr [16]byte
	_, err := io.ReadFull(br, hdr[:])
	if err == io.EOF {
		return strPairRec{}, false, nil
	}
	if err != nil {
		return strPairRec{}, false, err
	}
	n1U := binary.LittleEndian.Uint32(hdr[0:4])
	n2U := binary.LittleEndian.Uint32(hdr[4:8])
	if n1U > uint32(maxSealedPathBytes*2) || n2U > uint32(maxSealedPathBytes*2) {
		return strPairRec{}, false, fmt.Errorf("external sort string pair length (%d,%d) exceeds limit", n1U, n2U)
	}
	n1, n2 := int(n1U), int(n2U)
	tot := n1 + n2
	if cap(*scratch) < tot {
		*scratch = make([]byte, tot)
	}
	buf := (*scratch)[:tot]
	if _, err := io.ReadFull(br, buf); err != nil {
		return strPairRec{}, false, err
	}
	return strPairRec{
		k1:  string(buf[:n1]),
		k2:  string(buf[n1:tot]),
		val: binary.LittleEndian.Uint64(hdr[8:16]),
	}, true, nil
}

func (s *strPairSorter) flushRun() error {
	if len(s.buf) == 0 {
		return nil
	}
	sort.Slice(s.buf, func(i, j int) bool { return strPairLess(s.buf[i], s.buf[j]) })
	f, err := os.CreateTemp(s.dir, "sprun-*.bin")
	if err != nil {
		return err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	for _, r := range s.buf {
		if err := writeStrPairRec(bw, r); err != nil {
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

func (s *strPairSorter) Merge(emit func(k1, k2 string, val uint64) error) error {
	if len(s.runs) == 0 {
		sort.Slice(s.buf, func(i, j int) bool { return strPairLess(s.buf[i], s.buf[j]) })
		for _, r := range s.buf {
			if err := emit(r.k1, r.k2, r.val); err != nil {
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
	return mergeStrPairRuns(s.runs, emit)
}

func (s *strPairSorter) mergeBatchToFile(paths []string) (string, error) {
	f, err := os.CreateTemp(s.dir, "msprun-*.bin")
	if err != nil {
		return "", err
	}
	name := f.Name()
	bw := bufio.NewWriterSize(f, 64<<10)
	err = mergeStrPairRuns(paths, func(k1, k2 string, val uint64) error {
		return writeStrPairRec(bw, strPairRec{k1: k1, k2: k2, val: val})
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

func (s *strPairSorter) Close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	err := os.RemoveAll(s.dir)
	s.dir = ""
	s.buf = nil
	s.runs = nil
	return err
}

type strPairRunReader struct {
	f       *os.File
	br      *bufio.Reader
	scratch []byte
	cur     strPairRec
}

type strPairRunHeap []*strPairRunReader

func (h strPairRunHeap) Len() int           { return len(h) }
func (h strPairRunHeap) Less(i, j int) bool { return strPairLess(h[i].cur, h[j].cur) }
func (h strPairRunHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *strPairRunHeap) Push(x any)        { *h = append(*h, x.(*strPairRunReader)) }
func (h *strPairRunHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

func mergeStrPairRuns(paths []string, emit func(k1, k2 string, val uint64) error) error {
	readers := make([]*strPairRunReader, 0, len(paths))
	defer func() {
		for _, r := range readers {
			_ = r.f.Close()
		}
	}()
	h := &strPairRunHeap{}
	heap.Init(h)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		rr := &strPairRunReader{f: f, br: bufio.NewReaderSize(f, 8<<10)}
		readers = append(readers, rr)
		rec, ok, err := readStrPairRec(rr.br, &rr.scratch)
		if err != nil {
			return err
		}
		if ok {
			rr.cur = rec
			heap.Push(h, rr)
		}
	}
	for h.Len() > 0 {
		rr := heap.Pop(h).(*strPairRunReader)
		rec := rr.cur
		if err := emit(rec.k1, rec.k2, rec.val); err != nil {
			return err
		}
		next, ok, err := readStrPairRec(rr.br, &rr.scratch)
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

// ---------------------------------------------------------------------------
// 3. External hard-link chain resolution and cycle detection (O(1) RAM)
// ---------------------------------------------------------------------------

// resolveHardLinksExternal resolves every (follower -> target) edge in edges
// to its root leader (follower -> rootLeader) and writes the sorted result to
// a file inside tempDir. Every follower and target must already have been
// verified to exist as a regular file in the archive. Multi-hop chains are
// resolved by pointer-jumping rounds on disk; both even and odd cycles are
// rejected.
func resolveHardLinksExternal(tempDir string, edges *strPairSorter, edgeCount int64, hasMultiHop bool) (string, error) {
	if edgeCount == 0 || edges == nil {
		return "", nil
	}
	writeSorted := func(src *strPairSorter, pattern string) (string, error) {
		f, err := os.CreateTemp(tempDir, pattern)
		if err != nil {
			return "", err
		}
		name := f.Name()
		bw := bufio.NewWriterSize(f, 64<<10)
		if err := src.Merge(func(k1, k2 string, val uint64) error {
			return writeStrPairRec(bw, strPairRec{k1: k1, k2: k2, val: val})
		}); err != nil {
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

	curPath, err := writeSorted(edges, "ebs-hl-cur-*.bin")
	if err != nil {
		return "", err
	}
	if !hasMultiHop {
		return curPath, nil
	}

	// An acyclic graph on E edges has max chain length E, so ceil(log2(E))+1
	// pointer-jumping rounds resolve every acyclic chain. Any edge still
	// advancing after that belongs to a cycle (including odd-length cycles).
	maxRounds := 1
	for n := edgeCount; n > 1; n = (n + 1) / 2 {
		maxRounds++
	}
	maxRounds++

	for round := 0; round < maxRounds; round++ {
		byTarget, err := newStrPairSorter(tempDir)
		if err != nil {
			_ = os.Remove(curPath)
			return "", err
		}
		curF, err := os.Open(curPath)
		if err != nil {
			_ = byTarget.Close()
			_ = os.Remove(curPath)
			return "", err
		}
		br := bufio.NewReaderSize(curF, 64<<10)
		var scratch []byte
		for {
			rec, ok, rerr := readStrPairRec(br, &scratch)
			if rerr != nil {
				_ = curF.Close()
				_ = byTarget.Close()
				_ = os.Remove(curPath)
				return "", rerr
			}
			if !ok {
				break
			}
			// k1 = target, k2 = follower
			if err := byTarget.Add(rec.k2, rec.k1, 0); err != nil {
				_ = curF.Close()
				_ = byTarget.Close()
				_ = os.Remove(curPath)
				return "", err
			}
		}
		_ = curF.Close()

		// Merge-join byTarget (sorted by target) against curPath (sorted by follower).
		follF, err := os.Open(curPath)
		if err != nil {
			_ = byTarget.Close()
			_ = os.Remove(curPath)
			return "", err
		}
		fbr := bufio.NewReaderSize(follF, 64<<10)
		var fScratch []byte
		curFoll, haveFoll, ferr := readStrPairRec(fbr, &fScratch)
		if ferr != nil {
			_ = follF.Close()
			_ = byTarget.Close()
			_ = os.Remove(curPath)
			return "", ferr
		}

		nextSorter, err := newStrPairSorter(tempDir)
		if err != nil {
			_ = follF.Close()
			_ = byTarget.Close()
			_ = os.Remove(curPath)
			return "", err
		}
		changed := false
		var firstChanged string

		merr := byTarget.Merge(func(target, follower string, _ uint64) error {
			for haveFoll && curFoll.k1 < target {
				var rerr error
				curFoll, haveFoll, rerr = readStrPairRec(fbr, &fScratch)
				if rerr != nil {
					return rerr
				}
			}
			if haveFoll && curFoll.k1 == target {
				newTarget := curFoll.k2
				if newTarget == follower {
					return fmt.Errorf("%q is a hard link in a loop", follower)
				}
				changed = true
				if firstChanged == "" {
					firstChanged = follower
				}
				return nextSorter.Add(follower, newTarget, 0)
			}
			return nextSorter.Add(follower, target, 0)
		})
		_ = follF.Close()
		_ = byTarget.Close()
		if merr != nil {
			_ = nextSorter.Close()
			_ = os.Remove(curPath)
			return "", merr
		}

		nextPath, werr := writeSorted(nextSorter, "ebs-hl-next-*.bin")
		_ = nextSorter.Close()
		_ = os.Remove(curPath)
		if werr != nil {
			return "", werr
		}
		curPath = nextPath
		if !changed {
			return curPath, nil
		}
		if round == maxRounds-1 {
			_ = os.Remove(curPath)
			return "", fmt.Errorf("%q is a hard link in a loop", firstChanged)
		}
	}
	return curPath, nil
}
