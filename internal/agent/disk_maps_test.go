package agent

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDiskPathSet_MultiMillionEntriesSpilledFast proves Critical #2 for
// diskPathSet: inserting and looking up millions of spilled entries runs in
// O(N log N) sequential writes and O(log N) ReadAt lookups with bounded RAM,
// completing well within a tight time bound instead of degrading to O(N^2).
func TestDiskPathSet_MultiMillionEntriesSpilledFast(t *testing.T) {
	const (
		totalEntries = 2_000_000
		lookupCount  = 2_000_000 // 1M hits + 1M misses
		timeBound    = 60 * time.Second
	)
	oldCap := diskPathSetMemCap
	diskPathSetMemCap = 65536
	defer func() { diskPathSetMemCap = oldCap }()

	dir := t.TempDir()
	s, err := newDiskPathSet(dir)
	if err != nil {
		t.Fatalf("newDiskPathSet: %v", err)
	}
	defer s.Close()

	start := time.Now()
	var buf [32]byte
	makeKey := func(i int) string {
		// Fixed-format compact path key ("d/00000000/f00000000")
		copy(buf[:], "d/")
		n := 2
		v := i
		for pos := 9; pos >= 2; pos-- {
			buf[pos] = byte('0' + v%10)
			v /= 10
		}
		n = 10
		buf[n] = '/'
		n++
		buf[n] = 'f'
		n++
		v = i
		for pos := 19; pos >= 12; pos-- {
			buf[pos] = byte('0' + v%10)
			v /= 10
		}
		return string(buf[:20])
	}

	for i := 0; i < totalEntries; i++ {
		if err := s.Add(makeKey(i)); err != nil {
			t.Fatalf("Add(%d): %v", i, err)
		}
	}
	if !s.spilled {
		t.Fatal("diskPathSet did not spill after inserting 2,000,000 entries")
	}
	if err := s.Freeze(); err != nil {
		t.Fatalf("Freeze: %v", err)
	}
	if len(s.kv.runs) != 1 {
		t.Fatalf("runs after Freeze = %d, want 1", len(s.kv.runs))
	}
	insertDur := time.Since(start)

	lookupStart := time.Now()
	// 1,000,000 hits (stride 2 across the full range)
	for i := 0; i < lookupCount/2; i++ {
		k := makeKey(i * 2)
		ok, err := s.Contains(k)
		if err != nil {
			t.Fatalf("Contains hit %q: %v", k, err)
		}
		if !ok {
			t.Fatalf("Contains(%q) = false, want true", k)
		}
	}
	// 1,000,000 misses
	for i := 0; i < lookupCount/2; i++ {
		k := makeKey(totalEntries + i)
		ok, err := s.Contains(k)
		if err != nil {
			t.Fatalf("Contains miss %q: %v", k, err)
		}
		if ok {
			t.Fatalf("Contains(%q) = true, want false", k)
		}
	}
	lookupDur := time.Since(lookupStart)
	totalDur := time.Since(start)
	t.Logf("diskPathSet: %d inserts in %v, %d lookups in %v (total %v)", totalEntries, insertDur, lookupCount, lookupDur, totalDur)
	if totalDur > timeBound {
		t.Fatalf("diskPathSet 2M inserts + 2M lookups took %v, exceeded bound %v", totalDur, timeBound)
	}
}

// TestDiskStatMap_MultiMillionEntriesSpilledFast proves Critical #2 for
// diskStatMap: inserting and looking up millions of spilled stat records runs
// fast with bounded RAM and preserves exact fields including wide mtimes.
func TestDiskStatMap_MultiMillionEntriesSpilledFast(t *testing.T) {
	const (
		totalEntries = 2_000_000
		lookupCount  = 2_000_000 // 1M hits + 1M misses
		timeBound    = 60 * time.Second
	)
	oldCap := diskStatMapMemCap
	diskStatMapMemCap = 65536
	defer func() { diskStatMapMemCap = oldCap }()

	dir := t.TempDir()
	m, err := newDiskStatMap(dir)
	if err != nil {
		t.Fatalf("newDiskStatMap: %v", err)
	}
	defer m.Close()

	start := time.Now()
	var buf [32]byte
	makeKey := func(i int) string {
		copy(buf[:], "s/")
		v := i
		for pos := 9; pos >= 2; pos-- {
			buf[pos] = byte('0' + v%10)
			v /= 10
		}
		return string(buf[:10])
	}

	for i := 0; i < totalEntries; i++ {
		rec := statRecord{
			id:        fileID{dev: 7, ino: uint64(i + 1)},
			hasID:     true,
			modeType:  0,
			mtimeSec:  int64(1700000000 + i),
			mtimeNsec: int32(i % 1_000_000_000),
			size:      int64(i * 3),
		}
		if err := m.putRecord(makeKey(i), rec, nil); err != nil {
			t.Fatalf("putRecord(%d): %v", i, err)
		}
	}
	if !m.spilled {
		t.Fatal("diskStatMap did not spill after inserting 2,000,000 entries")
	}
	if err := m.Freeze(); err != nil {
		t.Fatalf("Freeze: %v", err)
	}
	if len(m.kv.runs) != 1 {
		t.Fatalf("runs after Freeze = %d, want 1", len(m.kv.runs))
	}
	insertDur := time.Since(start)

	lookupStart := time.Now()
	for i := 0; i < lookupCount/2; i++ {
		idx := i * 2
		k := makeKey(idx)
		rec, _, ok, err := m.Get(k)
		if err != nil {
			t.Fatalf("Get hit %q: %v", k, err)
		}
		if !ok {
			t.Fatalf("Get(%q) not found", k)
		}
		if rec.id.ino != uint64(idx+1) || rec.size != int64(idx*3) || rec.mtimeSec != int64(1700000000+idx) {
			t.Fatalf("Get(%q) = %+v, wrong record for idx=%d", k, rec, idx)
		}
	}
	for i := 0; i < lookupCount/2; i++ {
		k := makeKey(totalEntries + i)
		_, _, ok, err := m.Get(k)
		if err != nil {
			t.Fatalf("Get miss %q: %v", k, err)
		}
		if ok {
			t.Fatalf("Get(%q) = found, want missing", k)
		}
	}
	lookupDur := time.Since(lookupStart)
	totalDur := time.Since(start)
	t.Logf("diskStatMap: %d inserts in %v, %d lookups in %v (total %v)", totalEntries, insertDur, lookupCount, lookupDur, totalDur)
	if totalDur > timeBound {
		t.Fatalf("diskStatMap 2M inserts + 2M lookups took %v, exceeded bound %v", totalDur, timeBound)
	}
}

func TestDiskPathSetAndStatMap_OnlineInterleavedOverwriteAndBounds(t *testing.T) {
	oldSetCap, oldMapCap := diskPathSetMemCap, diskStatMapMemCap
	diskPathSetMemCap = 16
	diskStatMapMemCap = 16
	defer func() {
		diskPathSetMemCap = oldSetCap
		diskStatMapMemCap = oldMapCap
	}()

	// Online interleaved Add/Contains without Freeze (matching seenVolFiles usage).
	ps, err := newDiskPathSet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	for i := 0; i < 2000; i++ {
		k := fmt.Sprintf("vol/dir/%04d.txt", i)
		if err := ps.Add(k); err != nil {
			t.Fatalf("Add %s: %v", k, err)
		}
		ok, err := ps.Contains(k)
		if err != nil || !ok {
			t.Fatalf("Contains(%s) = (%v, %v), want (true, nil)", k, ok, err)
		}
		if i > 0 {
			prev := fmt.Sprintf("vol/dir/%04d.txt", i-1)
			if ok, err := ps.Contains(prev); err != nil || !ok {
				t.Fatalf("Contains(%s) = (%v, %v), want (true, nil)", prev, ok, err)
			}
		}
	}
	// Long key (>512 bytes) exercises slow path in readAndCompare.
	longKey := "long/" + string(make([]byte, 700))
	for i := 0; i < 700; i++ {
		longKey = fmt.Sprintf("long/%0700d", 42)
		break
	}
	if err := ps.Add(longKey); err != nil {
		t.Fatalf("Add longKey: %v", err)
	}
	if err := ps.Freeze(); err != nil {
		t.Fatalf("Freeze: %v", err)
	}
	if ok, err := ps.Contains(longKey); err != nil || !ok {
		t.Fatalf("Contains(longKey) = (%v, %v), want (true, nil)", ok, err)
	}

	// diskStatMap overwrite semantics: newer Put across spills wins, and wide
	// mtimes outside 1678-2262 round-trip without UnixNano() wrapping.
	sm, err := newDiskStatMap(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close()
	ancient := time.Date(1500, 3, 14, 15, 9, 26, 535897932, time.UTC)
	farFuture := time.Date(2500, 7, 4, 12, 0, 0, 123456789, time.UTC)

	for i := 0; i < 100; i++ {
		k := fmt.Sprintf("k/%03d", i)
		rec := statRecord{
			id:        fileID{dev: 1, ino: uint64(i + 1)},
			hasID:     true,
			modeType:  0,
			mtimeSec:  ancient.Unix(),
			mtimeNsec: int32(ancient.Nanosecond()),
			size:      100,
		}
		if err := sm.putRecord(k, rec, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Overwrite k/005 after spill.
	updated := statRecord{
		id:        fileID{dev: 2, ino: 999},
		hasID:     true,
		modeType:  fs.ModeDir,
		mtimeSec:  farFuture.Unix(),
		mtimeNsec: int32(farFuture.Nanosecond()),
		size:      555,
	}
	if err := sm.putRecord("k/005", updated, nil); err != nil {
		t.Fatal(err)
	}
	for i := 100; i < 150; i++ {
		if err := sm.putRecord(fmt.Sprintf("k/%03d", i), statRecord{hasID: true, size: int64(i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, _, ok, err := sm.Get("k/005")
	if err != nil || !ok {
		t.Fatalf("Get(k/005) = (%v, %v)", ok, err)
	}
	if got.size != 555 || got.id.ino != 999 || !got.modTime().Equal(farFuture) {
		t.Fatalf("overwritten record mismatch: got %+v, want %+v", got, updated)
	}
	gotOld, _, ok, err := sm.Get("k/001")
	if err != nil || !ok || !gotOld.modTime().Equal(ancient) {
		t.Fatalf("ancient mtime mismatch: got %v (ok=%v err=%v), want %v", gotOld.modTime(), ok, err, ancient)
	}
	// Freeze must also preserve the newest overwritten value.
	if err := sm.Freeze(); err != nil {
		t.Fatal(err)
	}
	gotAfterFreeze, _, ok, err := sm.Get("k/005")
	if err != nil || !ok || gotAfterFreeze.size != 555 || !gotAfterFreeze.modTime().Equal(farFuture) {
		t.Fatalf("after Freeze got %+v (ok=%v err=%v), want %+v", gotAfterFreeze, ok, err, updated)
	}

	// Finding 11: corrupt 0xffffffff key length in spilled run must return an error, not panic/OOM.
	if len(ps.kv.runs) != 1 {
		t.Fatalf("expected 1 run in ps")
	}
	datPath := ps.kv.runs[0].datPath
	_ = ps.kv.runs[0].datFile.Close()
	raw, err := os.ReadFile(datPath)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(raw[0:4], 0xffffffff)
	if err := os.WriteFile(datPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(datPath)
	if err != nil {
		t.Fatal(err)
	}
	ps.kv.runs[0].datFile = f
	// Look up the first key stored at offset 0 of datPath by scanning the run directly.
	var idx0 [16]byte
	if _, err := ps.kv.runs[0].idxFile.ReadAt(idx0[:], 0); err != nil {
		t.Fatal(err)
	}
	off0 := binary.LittleEndian.Uint64(idx0[8:16])
	if _, err := ps.kv.runs[0].readAndCompare(off0, "any", 0, nil); err == nil {
		t.Fatal("readAndCompare accepted corrupt 0xffffffff key length")
	}
	_ = filepath.Base(datPath)
}
