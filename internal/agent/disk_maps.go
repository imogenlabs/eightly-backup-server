package agent

import (
	"bufio"
	"container/heap"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

var (
	diskPathSetMemCap = 32768
	diskStatMapMemCap = 32768
)

const (
	// maxDiskKVKeyBytes bounds any key stored in an on-disk set or stat map.
	maxDiskKVKeyBytes = maxSealedPathBytes * 2
	// diskKVMaxFenceposts bounds the in-memory sparse hash index per run
	// (16,384 * 8 bytes = 128 KiB max per run, O(1) RAM regardless of N).
	diskKVMaxFenceposts = 16384
	// diskKVPageEntries is how many 16-byte index entries fit in one 4 KiB read.
	diskKVPageEntries = 256
	// statRecordWireSize is the fixed binary encoding size of statRecord.
	statRecordWireSize = 41
)

func hashKey64(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

// ---------------------------------------------------------------------------
// Shared on-disk LSM sorted-run index (O(1) RAM, O(N log N) writes, O(log N) ReadAt)
// ---------------------------------------------------------------------------

type kvMemItem struct {
	hash uint64
	key  string
	val  [statRecordWireSize]byte
}

type diskKVRun struct {
	datPath string
	idxPath string
	datFile *os.File
	idxFile *os.File
	count   int64
	stride  int64
	fence   []uint64
}

func (r *diskKVRun) closeAndRemove(remove bool) error {
	var firstErr error
	if r.datFile != nil {
		if err := r.datFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.datFile = nil
	}
	if r.idxFile != nil {
		if err := r.idxFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.idxFile = nil
	}
	if remove {
		if r.datPath != "" {
			_ = os.Remove(r.datPath)
		}
		if r.idxPath != "" {
			_ = os.Remove(r.idxPath)
		}
	}
	return firstErr
}

type diskKV struct {
	dir       string
	valSize   int
	nextRunID int
	runs      []*diskKVRun // oldest -> newest
}

func newDiskKV(tempDir, prefix string, valSize int) (*diskKV, error) {
	dir, err := os.MkdirTemp(tempDir, prefix)
	if err != nil {
		return nil, err
	}
	return &diskKV{dir: dir, valSize: valSize}, nil
}

func (kv *diskKV) newRunPaths() (string, string) {
	id := kv.nextRunID
	kv.nextRunID++
	return filepath.Join(kv.dir, fmt.Sprintf("r-%06d.dat", id)),
		filepath.Join(kv.dir, fmt.Sprintf("r-%06d.idx", id))
}

type diskKVRunWriter struct {
	datPath string
	idxPath string
	datF    *os.File
	idxF    *os.File
	datBW   *bufio.Writer
	idxBW   *bufio.Writer
	valSize int
	dataOff uint64
	count   int64
	stride  int64
	fence   []uint64
}

func (kv *diskKV) newRunWriter(maxExpected int64) (*diskKVRunWriter, error) {
	datPath, idxPath := kv.newRunPaths()
	datF, err := os.Create(datPath)
	if err != nil {
		return nil, err
	}
	idxF, err := os.Create(idxPath)
	if err != nil {
		_ = datF.Close()
		_ = os.Remove(datPath)
		return nil, err
	}
	stride := int64(1)
	if maxExpected > diskKVMaxFenceposts {
		stride = (maxExpected + diskKVMaxFenceposts - 1) / diskKVMaxFenceposts
	}
	fenceCap := int(maxExpected/stride) + 1
	if fenceCap > diskKVMaxFenceposts+1 {
		fenceCap = diskKVMaxFenceposts + 1
	}
	return &diskKVRunWriter{
		datPath: datPath,
		idxPath: idxPath,
		datF:    datF,
		idxF:    idxF,
		datBW:   bufio.NewWriterSize(datF, 64<<10),
		idxBW:   bufio.NewWriterSize(idxF, 64<<10),
		valSize: kv.valSize,
		stride:  stride,
		fence:   make([]uint64, 0, fenceCap),
	}, nil
}

func (w *diskKVRunWriter) abort() {
	if w.datF != nil {
		_ = w.datF.Close()
		_ = os.Remove(w.datPath)
		w.datF = nil
	}
	if w.idxF != nil {
		_ = w.idxF.Close()
		_ = os.Remove(w.idxPath)
		w.idxF = nil
	}
}

func (w *diskKVRunWriter) write(h uint64, key string, val []byte) error {
	if w.count%w.stride == 0 {
		w.fence = append(w.fence, h)
	}
	var idxRec [16]byte
	binary.LittleEndian.PutUint64(idxRec[0:8], h)
	binary.LittleEndian.PutUint64(idxRec[8:16], w.dataOff)
	if _, err := w.idxBW.Write(idxRec[:]); err != nil {
		return err
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(key)))
	if _, err := w.datBW.Write(hdr[:]); err != nil {
		return err
	}
	if w.valSize > 0 {
		if _, err := w.datBW.Write(val[:w.valSize]); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w.datBW, key); err != nil {
		return err
	}
	w.dataOff += uint64(4 + w.valSize + len(key))
	w.count++
	return nil
}

func (w *diskKVRunWriter) finish() (*diskKVRun, error) {
	if err := w.datBW.Flush(); err != nil {
		w.abort()
		return nil, err
	}
	if err := w.idxBW.Flush(); err != nil {
		w.abort()
		return nil, err
	}
	if err := w.datF.Close(); err != nil {
		w.datF = nil
		w.abort()
		return nil, err
	}
	w.datF = nil
	if err := w.idxF.Close(); err != nil {
		w.idxF = nil
		_ = os.Remove(w.datPath)
		_ = os.Remove(w.idxPath)
		return nil, err
	}
	w.idxF = nil

	datF, err := os.Open(w.datPath)
	if err != nil {
		_ = os.Remove(w.datPath)
		_ = os.Remove(w.idxPath)
		return nil, err
	}
	idxF, err := os.Open(w.idxPath)
	if err != nil {
		_ = datF.Close()
		_ = os.Remove(w.datPath)
		_ = os.Remove(w.idxPath)
		return nil, err
	}
	return &diskKVRun{
		datPath: w.datPath,
		idxPath: w.idxPath,
		datFile: datF,
		idxFile: idxF,
		count:   w.count,
		stride:  w.stride,
		fence:   w.fence,
	}, nil
}

func (kv *diskKV) flushSlice(items []kvMemItem) error {
	if len(items) == 0 {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].hash != items[j].hash {
			return items[i].hash < items[j].hash
		}
		return items[i].key < items[j].key
	})
	rw, err := kv.newRunWriter(int64(len(items)))
	if err != nil {
		return err
	}
	for i := range items {
		if err := rw.write(items[i].hash, items[i].key, items[i].val[:]); err != nil {
			rw.abort()
			return err
		}
	}
	run, err := rw.finish()
	if err != nil {
		return err
	}
	kv.runs = append(kv.runs, run)
	return kv.compactIfNeeded()
}

func (kv *diskKV) compactIfNeeded() error {
	// Maintain geometric run sizes (oldest largest -> newest smallest) so at
	// most O(log(N / memCap)) runs exist and total write I/O stays O(N log N).
	for len(kv.runs) >= 2 {
		n := len(kv.runs)
		older := kv.runs[n-2]
		newer := kv.runs[n-1]
		if newer.count < older.count {
			break
		}
		merged, err := kv.mergeRuns([]*diskKVRun{older, newer})
		if err != nil {
			return err
		}
		_ = older.closeAndRemove(true)
		_ = newer.closeAndRemove(true)
		kv.runs[n-2] = merged
		kv.runs[n-1] = nil
		kv.runs = kv.runs[:n-1]
	}
	return nil
}

// compactAll merges all runs into a single sorted run in one sequential k-way
// merge pass so subsequent read-heavy workloads inspect only 1 run per lookup.
func (kv *diskKV) compactAll() error {
	if len(kv.runs) <= 1 {
		return nil
	}
	merged, err := kv.mergeRuns(kv.runs)
	if err != nil {
		return err
	}
	for _, r := range kv.runs {
		_ = r.closeAndRemove(true)
	}
	kv.runs = []*diskKVRun{merged}
	return nil
}

type kvSeqReader struct {
	datF    *os.File
	idxF    *os.File
	datBR   *bufio.Reader
	idxBR   *bufio.Reader
	valSize int
	age     int // larger age = newer run (wins on duplicate key)
	scratch []byte
	curHash uint64
	curKey  string
	curVal  [statRecordWireSize]byte
}

func (r *kvSeqReader) next() (bool, error) {
	var idxRec [16]byte
	_, err := io.ReadFull(r.idxBR, idxRec[:])
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	r.curHash = binary.LittleEndian.Uint64(idxRec[0:8])

	var hdr [4]byte
	if _, err := io.ReadFull(r.datBR, hdr[:]); err != nil {
		return false, err
	}
	kLenU := binary.LittleEndian.Uint32(hdr[:])
	if kLenU > uint32(maxDiskKVKeyBytes) {
		return false, fmt.Errorf("spilled index key length %d exceeds limit", kLenU)
	}
	kLen := int(kLenU)
	if r.valSize > 0 {
		if _, err := io.ReadFull(r.datBR, r.curVal[:r.valSize]); err != nil {
			return false, err
		}
	}
	if cap(r.scratch) < kLen {
		r.scratch = make([]byte, kLen)
	}
	kBuf := r.scratch[:kLen]
	if _, err := io.ReadFull(r.datBR, kBuf); err != nil {
		return false, err
	}
	r.curKey = string(kBuf)
	return true, nil
}

type kvMergeHeap []*kvSeqReader

func (h kvMergeHeap) Len() int { return len(h) }
func (h kvMergeHeap) Less(i, j int) bool {
	if h[i].curHash != h[j].curHash {
		return h[i].curHash < h[j].curHash
	}
	if h[i].curKey != h[j].curKey {
		return h[i].curKey < h[j].curKey
	}
	// Newer run (larger age) pops first so it wins on duplicate key.
	return h[i].age > h[j].age
}
func (h kvMergeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *kvMergeHeap) Push(x any)   { *h = append(*h, x.(*kvSeqReader)) }
func (h *kvMergeHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

func (kv *diskKV) mergeRuns(src []*diskKVRun) (*diskKVRun, error) {
	var totalMax int64
	for _, r := range src {
		totalMax += r.count
	}
	readers := make([]*kvSeqReader, 0, len(src))
	defer func() {
		for _, r := range readers {
			_ = r.datF.Close()
			_ = r.idxF.Close()
		}
	}()

	h := &kvMergeHeap{}
	heap.Init(h)
	for age, run := range src {
		datF, err := os.Open(run.datPath)
		if err != nil {
			return nil, err
		}
		idxF, err := os.Open(run.idxPath)
		if err != nil {
			_ = datF.Close()
			return nil, err
		}
		sr := &kvSeqReader{
			datF:    datF,
			idxF:    idxF,
			datBR:   bufio.NewReaderSize(datF, 32<<10),
			idxBR:   bufio.NewReaderSize(idxF, 16<<10),
			valSize: kv.valSize,
			age:     age,
		}
		readers = append(readers, sr)
		ok, err := sr.next()
		if err != nil {
			return nil, err
		}
		if ok {
			heap.Push(h, sr)
		}
	}

	rw, err := kv.newRunWriter(totalMax)
	if err != nil {
		return nil, err
	}
	var (
		haveLast bool
		lastHash uint64
		lastKey  string
	)
	for h.Len() > 0 {
		sr := heap.Pop(h).(*kvSeqReader)
		if !haveLast || sr.curHash != lastHash || sr.curKey != lastKey {
			if err := rw.write(sr.curHash, sr.curKey, sr.curVal[:]); err != nil {
				rw.abort()
				return nil, err
			}
			haveLast = true
			lastHash = sr.curHash
			lastKey = sr.curKey
		}
		ok, err := sr.next()
		if err != nil {
			rw.abort()
			return nil, err
		}
		if ok {
			heap.Push(h, sr)
		}
	}
	return rw.finish()
}

func (r *diskKVRun) get(h uint64, key string, valSize int, valOut []byte) (bool, error) {
	if r.count == 0 || len(r.fence) == 0 {
		return false, nil
	}
	fIdx := sort.Search(len(r.fence), func(i int) bool { return r.fence[i] >= h })
	var lo, hi int64
	if fIdx == 0 {
		if r.fence[0] > h {
			return false, nil
		}
		lo, hi = 0, 1
	} else {
		lo = int64(fIdx-1) * r.stride
		if fIdx < len(r.fence) {
			if r.fence[fIdx] > h {
				hi = int64(fIdx) * r.stride
			} else {
				hi = int64(fIdx)*r.stride + 1
			}
		} else {
			hi = r.count
		}
	}
	if hi > r.count {
		hi = r.count
	}

	var probe [8]byte
	for hi-lo > diskKVPageEntries {
		mid := lo + (hi-lo)/2
		if _, err := r.idxFile.ReadAt(probe[:], mid*16); err != nil {
			return false, err
		}
		if binary.LittleEndian.Uint64(probe[:]) < h {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	pageLen := int(hi - lo)
	if pageLen <= 0 {
		return false, nil
	}
	var page [diskKVPageEntries * 16]byte
	pageSlice := page[:pageLen*16]
	if _, err := r.idxFile.ReadAt(pageSlice, lo*16); err != nil {
		return false, err
	}
	rel := sort.Search(pageLen, func(i int) bool {
		return binary.LittleEndian.Uint64(pageSlice[i*16:i*16+8]) >= h
	})
	pos := lo + int64(rel)

	var oneIdx [16]byte
	for pos < r.count {
		var slotHash, dataOff uint64
		if pos < hi {
			off := int(pos-lo) * 16
			slotHash = binary.LittleEndian.Uint64(pageSlice[off : off+8])
			dataOff = binary.LittleEndian.Uint64(pageSlice[off+8 : off+16])
		} else {
			if _, err := r.idxFile.ReadAt(oneIdx[:], pos*16); err != nil {
				return false, err
			}
			slotHash = binary.LittleEndian.Uint64(oneIdx[0:8])
			dataOff = binary.LittleEndian.Uint64(oneIdx[8:16])
		}
		if slotHash != h {
			return false, nil
		}
		match, err := r.readAndCompare(dataOff, key, valSize, valOut)
		if err != nil {
			return false, err
		}
		if match {
			return true, nil
		}
		pos++
	}
	return false, nil
}

func (r *diskKVRun) readAndCompare(dataOff uint64, key string, valSize int, valOut []byte) (bool, error) {
	headLen := 4 + valSize
	need := headLen + len(key)
	var small [512]byte
	if need <= len(small) {
		n, err := r.datFile.ReadAt(small[:need], int64(dataOff))
		if err != nil && err != io.EOF {
			return false, err
		}
		if n < headLen {
			return false, io.ErrUnexpectedEOF
		}
		kLenU := binary.LittleEndian.Uint32(small[0:4])
		if kLenU > uint32(maxDiskKVKeyBytes) {
			return false, fmt.Errorf("spilled index key length %d exceeds limit", kLenU)
		}
		if kLenU != uint32(len(key)) {
			return false, nil
		}
		if n < need {
			return false, io.ErrUnexpectedEOF
		}
		if string(small[headLen:need]) != key {
			return false, nil
		}
		if valSize > 0 {
			copy(valOut[:valSize], small[4:headLen])
		}
		return true, nil
	}

	var head [4 + statRecordWireSize]byte
	if _, err := r.datFile.ReadAt(head[:headLen], int64(dataOff)); err != nil {
		return false, err
	}
	kLenU := binary.LittleEndian.Uint32(head[0:4])
	if kLenU > uint32(maxDiskKVKeyBytes) {
		return false, fmt.Errorf("spilled index key length %d exceeds limit", kLenU)
	}
	if kLenU != uint32(len(key)) {
		return false, nil
	}
	kBuf := make([]byte, len(key))
	if _, err := r.datFile.ReadAt(kBuf, int64(dataOff)+int64(headLen)); err != nil {
		return false, err
	}
	if string(kBuf) != key {
		return false, nil
	}
	if valSize > 0 {
		copy(valOut[:valSize], head[4:headLen])
	}
	return true, nil
}

func (kv *diskKV) get(key string, valOut []byte) (bool, error) {
	if len(kv.runs) == 0 {
		return false, nil
	}
	h := hashKey64(key)
	for i := len(kv.runs) - 1; i >= 0; i-- {
		ok, err := kv.runs[i].get(h, key, kv.valSize, valOut)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func (kv *diskKV) close() error {
	if kv == nil || kv.dir == "" {
		return nil
	}
	for _, r := range kv.runs {
		_ = r.closeAndRemove(false)
	}
	kv.runs = nil
	err := os.RemoveAll(kv.dir)
	kv.dir = ""
	return err
}

// ---------------------------------------------------------------------------
// 4. Bounded-memory online path set (spills to sorted LSM runs on disk)
// ---------------------------------------------------------------------------

type diskPathSet struct {
	kv      *diskKV
	mem     map[string]struct{}
	spilled bool
}

func newDiskPathSet(tempDir string) (*diskPathSet, error) {
	kv, err := newDiskKV(tempDir, "ebs-pset-*", 0)
	if err != nil {
		return nil, err
	}
	return &diskPathSet{kv: kv, mem: map[string]struct{}{}}, nil
}

func (s *diskPathSet) flushMem() error {
	if len(s.mem) == 0 {
		return nil
	}
	items := make([]kvMemItem, 0, len(s.mem))
	for k := range s.mem {
		items = append(items, kvMemItem{hash: hashKey64(k), key: k})
	}
	if err := s.kv.flushSlice(items); err != nil {
		return err
	}
	clear(s.mem)
	s.spilled = true
	return nil
}

func (s *diskPathSet) Add(p string) error {
	if len(p) > maxDiskKVKeyBytes {
		return fmt.Errorf("path length %d exceeds limit", len(p))
	}
	s.mem[p] = struct{}{}
	if len(s.mem) > diskPathSetMemCap {
		return s.flushMem()
	}
	return nil
}

// Freeze compacts any spilled runs into a single sorted run for fastest
// read-only lookups. Calling Add after Freeze remains safe.
func (s *diskPathSet) Freeze() error {
	if s == nil || !s.spilled {
		return nil
	}
	if err := s.flushMem(); err != nil {
		return err
	}
	return s.kv.compactAll()
}

func (s *diskPathSet) Contains(p string) (bool, error) {
	if s == nil {
		return false, nil
	}
	if _, ok := s.mem[p]; ok {
		return true, nil
	}
	if !s.spilled {
		return false, nil
	}
	return s.kv.get(p, nil)
}

func (s *diskPathSet) Close() error {
	if s == nil {
		return nil
	}
	s.mem = nil
	if s.kv == nil {
		return nil
	}
	err := s.kv.close()
	s.kv = nil
	return err
}

// ---------------------------------------------------------------------------
// 5. Bounded-memory online stat map (path -> file identity/type/mtime/size)
// ---------------------------------------------------------------------------

type statRecord struct {
	id        fileID
	hasID     bool
	modeType  fs.FileMode
	mtimeSec  int64
	mtimeNsec int32
	size      int64
}

func makeStatRecord(root *os.Root, name string, fi os.FileInfo) statRecord {
	id, hasID := statFileID(root, name, fi)
	mt := fi.ModTime()
	return statRecord{
		id:        id,
		hasID:     hasID,
		modeType:  fi.Mode().Type(),
		mtimeSec:  mt.Unix(),
		mtimeNsec: int32(mt.Nanosecond()),
		size:      fi.Size(),
	}
}

func (r statRecord) modTime() time.Time {
	return time.Unix(r.mtimeSec, int64(r.mtimeNsec))
}

func (r statRecord) matches(root *os.Root, name string, cur os.FileInfo) bool {
	if cur == nil || r.modeType != cur.Mode().Type() || r.size != cur.Size() {
		return false
	}
	mt := cur.ModTime()
	if r.mtimeSec != mt.Unix() || r.mtimeNsec != int32(mt.Nanosecond()) {
		return false
	}
	if !r.hasID {
		// Fail closed for regular files and folders: without a recorded file ID
		// we cannot rule out a same-size/same-mtime swap. Only symlinks on
		// platforms without symlink file IDs (Windows) lack an ID.
		return r.modeType&os.ModeSymlink != 0
	}
	curID, ok := statFileID(root, name, cur)
	return ok && curID == r.id
}

func encodeStatRecord(dst []byte, rec statRecord) {
	binary.LittleEndian.PutUint64(dst[0:8], rec.id.dev)
	binary.LittleEndian.PutUint64(dst[8:16], rec.id.ino)
	if rec.hasID {
		dst[16] = 1
	} else {
		dst[16] = 0
	}
	binary.LittleEndian.PutUint32(dst[17:21], uint32(rec.modeType))
	binary.LittleEndian.PutUint64(dst[21:29], uint64(rec.mtimeSec))
	binary.LittleEndian.PutUint32(dst[29:33], uint32(rec.mtimeNsec))
	binary.LittleEndian.PutUint64(dst[33:41], uint64(rec.size))
}

func decodeStatRecord(src []byte) statRecord {
	return statRecord{
		id:        fileID{dev: binary.LittleEndian.Uint64(src[0:8]), ino: binary.LittleEndian.Uint64(src[8:16])},
		hasID:     src[16] == 1,
		modeType:  fs.FileMode(binary.LittleEndian.Uint32(src[17:21])),
		mtimeSec:  int64(binary.LittleEndian.Uint64(src[21:29])),
		mtimeNsec: int32(binary.LittleEndian.Uint32(src[29:33])),
		size:      int64(binary.LittleEndian.Uint64(src[33:41])),
	}
}

type diskStatMap struct {
	kv      *diskKV
	mem     map[string]statRecord
	memFI   map[string]os.FileInfo
	spilled bool
}

func newDiskStatMap(tempDir string) (*diskStatMap, error) {
	kv, err := newDiskKV(tempDir, "ebs-smap-*", statRecordWireSize)
	if err != nil {
		return nil, err
	}
	return &diskStatMap{
		kv:    kv,
		mem:   map[string]statRecord{},
		memFI: map[string]os.FileInfo{},
	}, nil
}

func (m *diskStatMap) flushMem() error {
	if len(m.mem) == 0 {
		return nil
	}
	items := make([]kvMemItem, 0, len(m.mem))
	for k, rec := range m.mem {
		item := kvMemItem{hash: hashKey64(k), key: k}
		encodeStatRecord(item.val[:], rec)
		items = append(items, item)
	}
	if err := m.kv.flushSlice(items); err != nil {
		return err
	}
	clear(m.mem)
	m.memFI = nil
	m.spilled = true
	return nil
}

func (m *diskStatMap) Put(key string, root *os.Root, name string, fi os.FileInfo) error {
	return m.putRecord(key, makeStatRecord(root, name, fi), fi)
}

func (m *diskStatMap) putRecord(key string, rec statRecord, fi os.FileInfo) error {
	if len(key) > maxDiskKVKeyBytes {
		return fmt.Errorf("stat map key length %d exceeds limit", len(key))
	}
	m.mem[key] = rec
	if !m.spilled && m.memFI != nil {
		m.memFI[key] = fi
	}
	if len(m.mem) > diskStatMapMemCap {
		return m.flushMem()
	}
	return nil
}

// Freeze compacts any spilled runs into a single sorted run for fastest
// read-only lookups. Calling Put after Freeze remains safe.
func (m *diskStatMap) Freeze() error {
	if m == nil || !m.spilled {
		return nil
	}
	if err := m.flushMem(); err != nil {
		return err
	}
	return m.kv.compactAll()
}

func (m *diskStatMap) Get(key string) (statRecord, os.FileInfo, bool, error) {
	if m == nil {
		return statRecord{}, nil, false, nil
	}
	if rec, ok := m.mem[key]; ok {
		var fi os.FileInfo
		if !m.spilled && m.memFI != nil {
			fi = m.memFI[key]
		}
		return rec, fi, true, nil
	}
	if !m.spilled {
		return statRecord{}, nil, false, nil
	}
	var raw [statRecordWireSize]byte
	ok, err := m.kv.get(key, raw[:])
	if err != nil || !ok {
		return statRecord{}, nil, false, err
	}
	return decodeStatRecord(raw[:]), nil, true, nil
}

func (m *diskStatMap) Close() error {
	if m == nil {
		return nil
	}
	m.mem = nil
	m.memFI = nil
	if m.kv == nil {
		return nil
	}
	err := m.kv.close()
	m.kv = nil
	return err
}
