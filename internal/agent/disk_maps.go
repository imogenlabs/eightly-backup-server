package agent

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

var (
	diskPathSetMemCap = 4096
	diskStatMapMemCap = 4096
)

const diskHashBuckets = 64

// ---------------------------------------------------------------------------
// 4. Bounded-memory online path set (spills to 64 hash buckets on disk)
// ---------------------------------------------------------------------------

type diskPathSet struct {
	dir     string
	mem     map[string]struct{}
	spilled bool
	buckets [diskHashBuckets]string
}

func newDiskPathSet(tempDir string) (*diskPathSet, error) {
	dir, err := os.MkdirTemp(tempDir, "ebs-pset-*")
	if err != nil {
		return nil, err
	}
	return &diskPathSet{dir: dir, mem: map[string]struct{}{}}, nil
}

func fnvBucket(s string) int {
	h := fnv.New64a()
	_, _ = io.WriteString(h, s)
	return int(h.Sum64() % diskHashBuckets)
}

func (s *diskPathSet) appendToBucket(p string) error {
	b := fnvBucket(p)
	if s.buckets[b] == "" {
		s.buckets[b] = filepath.Join(s.dir, fmt.Sprintf("b-%02d.bin", b))
	}
	f, err := os.OpenFile(s.buckets[b], os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(p)))
	if _, err := f.Write(hdr[:]); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := io.WriteString(f, p); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (s *diskPathSet) spillAll() error {
	for p := range s.mem {
		if err := s.appendToBucket(p); err != nil {
			return err
		}
	}
	s.mem = nil
	s.spilled = true
	return nil
}

func (s *diskPathSet) Add(p string) error {
	if !s.spilled {
		s.mem[p] = struct{}{}
		if len(s.mem) > diskPathSetMemCap {
			return s.spillAll()
		}
		return nil
	}
	return s.appendToBucket(p)
}

func (s *diskPathSet) Contains(p string) (bool, error) {
	if !s.spilled {
		_, ok := s.mem[p]
		return ok, nil
	}
	b := fnvBucket(p)
	path := s.buckets[b]
	if path == "" {
		return false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 16<<10)
	var hdr [4]byte
	var scratch []byte
	for {
		_, err := io.ReadFull(br, hdr[:])
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		n := int(binary.LittleEndian.Uint32(hdr[:]))
		if cap(scratch) < n {
			scratch = make([]byte, n)
		}
		buf := scratch[:n]
		if _, err := io.ReadFull(br, buf); err != nil {
			return false, err
		}
		if string(buf) == p {
			return true, nil
		}
	}
}

func (s *diskPathSet) Close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	err := os.RemoveAll(s.dir)
	s.dir = ""
	s.mem = nil
	return err
}

// ---------------------------------------------------------------------------
// 5. Bounded-memory online stat map (path -> file identity/type/mtime/size)
// ---------------------------------------------------------------------------

type statRecord struct {
	id        fileID
	hasID     bool
	modeType  fs.FileMode
	mtimeNano int64
	size      int64
}

func makeStatRecord(root *os.Root, name string, fi os.FileInfo) statRecord {
	id, hasID := statFileID(root, name, fi)
	return statRecord{
		id:        id,
		hasID:     hasID,
		modeType:  fi.Mode().Type(),
		mtimeNano: fi.ModTime().UnixNano(),
		size:      fi.Size(),
	}
}

func (r statRecord) matches(root *os.Root, name string, cur os.FileInfo) bool {
	if cur == nil || r.modeType != cur.Mode().Type() || r.mtimeNano != cur.ModTime().UnixNano() || r.size != cur.Size() {
		return false
	}
	if !r.hasID {
		return true
	}
	curID, ok := statFileID(root, name, cur)
	return ok && curID == r.id
}

type diskStatMap struct {
	dir     string
	mem     map[string]statRecord
	memFI   map[string]os.FileInfo
	spilled bool
	buckets [diskHashBuckets]string
}

func newDiskStatMap(tempDir string) (*diskStatMap, error) {
	dir, err := os.MkdirTemp(tempDir, "ebs-smap-*")
	if err != nil {
		return nil, err
	}
	return &diskStatMap{
		dir:   dir,
		mem:   map[string]statRecord{},
		memFI: map[string]os.FileInfo{},
	}, nil
}

func (m *diskStatMap) appendToBucket(key string, rec statRecord) error {
	b := fnvBucket(key)
	if m.buckets[b] == "" {
		m.buckets[b] = filepath.Join(m.dir, fmt.Sprintf("b-%02d.bin", b))
	}
	f, err := os.OpenFile(m.buckets[b], os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	var buf [41]byte
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(key)))
	binary.LittleEndian.PutUint64(buf[4:12], rec.id.dev)
	binary.LittleEndian.PutUint64(buf[12:20], rec.id.ino)
	if rec.hasID {
		buf[20] = 1
	}
	binary.LittleEndian.PutUint32(buf[21:25], uint32(rec.modeType))
	binary.LittleEndian.PutUint64(buf[25:33], uint64(rec.mtimeNano))
	binary.LittleEndian.PutUint64(buf[33:41], uint64(rec.size))
	if _, err := f.Write(buf[:]); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := io.WriteString(f, key); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (m *diskStatMap) spillAll() error {
	for k, rec := range m.mem {
		if err := m.appendToBucket(k, rec); err != nil {
			return err
		}
	}
	m.mem = nil
	m.memFI = nil
	m.spilled = true
	return nil
}

func (m *diskStatMap) Put(key string, root *os.Root, name string, fi os.FileInfo) error {
	rec := makeStatRecord(root, name, fi)
	if !m.spilled {
		m.mem[key] = rec
		m.memFI[key] = fi
		if len(m.mem) > diskStatMapMemCap {
			return m.spillAll()
		}
		return nil
	}
	return m.appendToBucket(key, rec)
}

func (m *diskStatMap) Get(key string) (statRecord, os.FileInfo, bool, error) {
	if m == nil {
		return statRecord{}, nil, false, nil
	}
	if !m.spilled {
		rec, ok := m.mem[key]
		if !ok {
			return statRecord{}, nil, false, nil
		}
		return rec, m.memFI[key], true, nil
	}
	b := fnvBucket(key)
	path := m.buckets[b]
	if path == "" {
		return statRecord{}, nil, false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return statRecord{}, nil, false, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 16<<10)
	var buf [41]byte
	var scratch []byte
	var foundRec statRecord
	found := false
	for {
		_, err := io.ReadFull(br, buf[:])
		if err == io.EOF {
			return foundRec, nil, found, nil
		}
		if err != nil {
			return statRecord{}, nil, false, err
		}
		n := int(binary.LittleEndian.Uint32(buf[0:4]))
		if cap(scratch) < n {
			scratch = make([]byte, n)
		}
		kbuf := scratch[:n]
		if _, err := io.ReadFull(br, kbuf); err != nil {
			return statRecord{}, nil, false, err
		}
		if string(kbuf) == key {
			foundRec = statRecord{
				id:        fileID{dev: binary.LittleEndian.Uint64(buf[4:12]), ino: binary.LittleEndian.Uint64(buf[12:20])},
				hasID:     buf[20] == 1,
				modeType:  fs.FileMode(binary.LittleEndian.Uint32(buf[21:25])),
				mtimeNano: int64(binary.LittleEndian.Uint64(buf[25:33])),
				size:      int64(binary.LittleEndian.Uint64(buf[33:41])),
			}
			found = true
		}
	}
}

func (m *diskStatMap) Close() error {
	if m == nil || m.dir == "" {
		return nil
	}
	err := os.RemoveAll(m.dir)
	m.dir = ""
	m.mem = nil
	m.memFI = nil
	return err
}
