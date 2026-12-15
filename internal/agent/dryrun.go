package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// Outcomes returned by DryRunRestore.
const (
	DryRunAllCameBack = "all_came_back"
	DryRunLeftOff     = "left_off"
	DryRunFailed      = "failed"
)

// DryRunOptions configures a server-side dry-run recovery check.
type DryRunOptions struct {
	Datastore       string
	BackupType      string
	BackupID        string
	BackupTime      string
	MasterKey       []byte
	SampleOverBytes int64
	SampleFiles     int
	SampleSeed      uint64
	ReadBytesPerSec int64
}

// DryRunFailure names one file that failed a dry-run recovery check and a
// plain reason why.
type DryRunFailure struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// DryRunResult summarizes one dry-run recovery check.
type DryRunResult struct {
	FilesTotal      int64           `json:"files_total"`
	FilesChecked    int64           `json:"files_checked"`
	BytesChecked    int64           `json:"bytes_checked"`
	Sample          bool            `json:"sample"`
	Duration        time.Duration   `json:"duration"`
	MetadataEntries int             `json:"metadata_entries"`
	Failed          []DryRunFailure `json:"failed,omitempty"`
	MetaProblems    []string        `json:"meta_problems,omitempty"`
	// Notes are things worth knowing that do not make the backup any less
	// recoverable, such as two names that differ only in case: they come back
	// side by side on a file system that tells them apart, and a restore onto
	// one that does not refuses them before writing anything.
	Notes   []string `json:"notes,omitempty"`
	Outcome string   `json:"outcome"`

	hasMetadata bool
}

// Summary returns a plain one-line description of the dry-run result.
func (r *DryRunResult) Summary() string {
	if r == nil {
		return "recovery check did not run"
	}
	switch r.Outcome {
	case DryRunAllCameBack:
		if r.hasMetadata || r.MetadataEntries > 0 {
			return "contents rebuilt and matched; folder and permission list read and matched"
		}
		return "contents rebuilt and matched"
	case DryRunLeftOff:
		return fmt.Sprintf("contents rebuilt and matched; %d problem(s) in the folder and permission list", len(r.MetaProblems))
	default:
		if len(r.Failed) > 0 {
			return fmt.Sprintf("%d of %d file(s) could not be rebuilt", len(r.Failed), r.FilesChecked)
		}
		return "recovery check failed"
	}
}

const maxCachedIndexEntries = 100_000

var errSizeMismatch = errors.New("size does not match")

type indexedFile struct {
	file    restoreFile
	entries []chunkfmt.DynamicEntry
	size    int64
	cached  bool
}

// DryRunRestore runs the agent's restore validation and chunk-reassembly pipeline
// against src without touching any disk. It verifies the manifest signature
// with opts.MasterKey, validates filenames and paths, loads and checks the
// metadata list, builds the restore plan, checks case-fold name clashes, and
// rebuilds every file (or a deterministic sample when the backup's real size
// exceeds opts.SampleOverBytes) through writeChunks into io.Discard and SHA-256.
//
// A bad master key, invalid manifest signature, damaged metadata list, or
// invalid restore plan refuses the whole run at once (returning an error). A
// missing or damaged file index or chunk fails that file and the run carries on
// with the remaining files.
func DryRunRestore(src RestoreSource, opts DryRunOptions) (*DryRunResult, error) {
	start := time.Now()

	typ := opts.BackupType
	if typ == "" {
		typ = "host"
	}
	manifest, ts, ms, err := streamAndClassifyManifest(src, opts.Datastore, typ, opts.BackupID, opts.BackupTime, "")
	if err != nil {
		return nil, err
	}
	spilled, err := spillAndValidateUnsealed(src, manifest, ms, typ, ts, prepareOptions{
		Datastore:  opts.Datastore,
		BackupType: typ,
		BackupID:   opts.BackupID,
		BackupTime: ts,
		MasterKey:  opts.MasterKey,
		RequireKey: true,
		KeepLinks:  true,
	}, "", false)
	if err != nil {
		return nil, err
	}
	defer spilled.Close()

	var notes []string
	var prevKey, prevFull string
	havePrev := false
	if err := spilled.clashSorter.Merge(func(key, full string, _ uint64) error {
		if havePrev && key == prevKey {
			if full == prevFull {
				return nil
			}
			if len(notes) < MaxLeftOffPaths {
				notes = append(notes, fmt.Sprintf("%q and %q differ only in case: they cannot both be restored onto a file system that ignores case", prevFull, full))
			}
			return nil
		}
		prevKey = key
		prevFull = full
		havePrev = true
		return nil
	}); err != nil {
		return nil, err
	}

	result := &DryRunResult{
		FilesTotal:      spilled.fileCount,
		MetadataEntries: int(spilled.metaEntryCount),
		MetaProblems:    append([]string(nil), spilled.metaProblems...),
		Notes:           notes,
		hasMetadata:     spilled.hasMeta,
	}

	// Build sorted file-offset table on disk so dry-run checks files in
	// deterministic path order in O(1) RAM.
	filesF, err := os.Open(spilled.filesPath)
	if err != nil {
		return nil, err
	}
	defer filesF.Close()

	locSorter, err := newPathKindSorter(spilled.dir)
	if err != nil {
		return nil, err
	}
	defer locSorter.Close()
	{
		fbr := bufio.NewReaderSize(filesF, 64<<10)
		var fScratch []byte
		var curOff int64
		for i := int64(0); i < spilled.fileCount; i++ {
			rec, rerr := readSpilledUnsealedFileRec(fbr, &fScratch)
			if rerr != nil {
				return nil, rerr
			}
			if err := locSorter.AddVal(rec.rel, 0, uint64(curOff)); err != nil {
				return nil, err
			}
			curOff += int64(20 + len(rec.name) + len(rec.csum) + len(rec.rel))
		}
	}
	sortedOffsPath := filepath.Join(spilled.dir, "sorted_ufile_offs.bin")
	sortedOffsF, err := os.Create(sortedOffsPath)
	if err != nil {
		return nil, err
	}
	defer sortedOffsF.Close()
	sbw := bufio.NewWriterSize(sortedOffsF, 64<<10)
	if err := locSorter.Merge(func(_ string, _ byte, off uint64) error {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], off)
		_, werr := sbw.Write(b[:])
		return werr
	}); err != nil {
		return nil, err
	}
	if err := sbw.Flush(); err != nil {
		return nil, err
	}
	_ = locSorter.Close()

	var lim *byteLimiter
	if opts.ReadBytesPerSec > 0 {
		lim = newByteLimiter(opts.ReadBytesPerSec)
	}
	fetch := func(dig string) ([]byte, error) {
		data, err := fetchVerifiedChunk(src, opts.Datastore, dig)
		if err != nil {
			return nil, err
		}
		if lim != nil {
			lim.take(len(data))
		}
		return data, nil
	}

	cachedIdx := map[int64][]chunkfmt.DynamicEntry{}
	var fScratch []byte
	verifyOne := func(ufileOff int64, preEntries []chunkfmt.DynamicEntry, preSize int64, hasPre bool) error {
		rec, rerr := readSpilledUnsealedFileRecAt(filesF, ufileOff, &fScratch)
		if rerr != nil {
			return rerr
		}
		result.FilesChecked++
		var idxStream *validatedIndexStream
		expectedSize := preSize
		if hasPre {
			idxStream = &validatedIndexStream{inline: preEntries}
		} else {
			var idxErr error
			idxStream, idxErr = openValidatedIndexStream(src, opts.Datastore, spilled.backupType, opts.BackupID, spilled.timestamp, rec.asRestoreFile(), spilled.dir)
			if idxErr != nil {
				result.Failed = append(result.Failed, DryRunFailure{Path: rec.rel, Reason: classifyDryRunError(idxErr)})
				return nil
			}
			defer idxStream.Close()
			var serr error
			expectedSize, serr = idxStream.DataSize()
			if serr != nil {
				result.Failed = append(result.Failed, DryRunFailure{Path: rec.rel, Reason: classifyDryRunError(serr)})
				return nil
			}
		}

		hasher := sha256.New()
		written, mismatch, werr := writeChunksStreamChecked(io.MultiWriter(io.Discard, hasher), idxStream, fetch)
		if werr != nil {
			result.Failed = append(result.Failed, DryRunFailure{Path: rec.rel, Reason: classifyDryRunError(werr)})
			return nil
		}
		_ = hasher.Sum(nil)
		if written != expectedSize || mismatch {
			result.Failed = append(result.Failed, DryRunFailure{Path: rec.rel, Reason: "size does not match"})
			return nil
		}
		result.BytesChecked += written
		return nil
	}

	if _, err := sortedOffsF.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	sbr := bufio.NewReaderSize(sortedOffsF, 64<<10)

	if opts.SampleOverBytes > 0 && opts.SampleFiles > 0 {
		validPath := filepath.Join(spilled.dir, "valid_files.bin")
		validF, err := os.Create(validPath)
		if err != nil {
			return nil, err
		}
		defer validF.Close()
		vbw := bufio.NewWriterSize(validF, 64<<10)

		var (
			validCount    int64
			largestPos    int64
			largestSize   int64
			realTotalSize int64
			cachedCount   int
			offBuf        [8]byte
			valBuf        [24]byte
		)
		for i := int64(0); i < spilled.fileCount; i++ {
			if _, rerr := io.ReadFull(sbr, offBuf[:]); rerr != nil {
				return nil, rerr
			}
			ufileOff := int64(binary.LittleEndian.Uint64(offBuf[:]))
			rec, rerr := readSpilledUnsealedFileRecAt(filesF, ufileOff, &fScratch)
			if rerr != nil {
				return nil, rerr
			}
			idxStream, idxErr := openValidatedIndexStream(src, opts.Datastore, spilled.backupType, opts.BackupID, spilled.timestamp, rec.asRestoreFile(), spilled.dir)
			if idxErr != nil {
				result.FilesChecked++
				result.Failed = append(result.Failed, DryRunFailure{Path: rec.rel, Reason: classifyDryRunError(idxErr)})
				continue
			}
			size, serr := idxStream.DataSize()
			if serr != nil {
				_ = idxStream.Close()
				result.FilesChecked++
				result.Failed = append(result.Failed, DryRunFailure{Path: rec.rel, Reason: classifyDryRunError(serr)})
				continue
			}
			realTotalSize = addDryRunSize(realTotalSize, size)
			if idxStream.IsInline() {
				entries := idxStream.InlineEntries()
				if cachedCount+len(entries) <= maxCachedIndexEntries {
					cachedIdx[rec.idx] = entries
					cachedCount += len(entries)
				}
			}
			_ = idxStream.Close()
			if validCount == 0 || size > largestSize {
				largestPos = validCount
				largestSize = size
			}
			binary.LittleEndian.PutUint64(valBuf[0:8], uint64(ufileOff))
			binary.LittleEndian.PutUint64(valBuf[8:16], uint64(size))
			binary.LittleEndian.PutUint64(valBuf[16:24], uint64(rec.idx))
			if _, werr := vbw.Write(valBuf[:]); werr != nil {
				return nil, werr
			}
			validCount++
		}
		if err := vbw.Flush(); err != nil {
			return nil, err
		}

		if realTotalSize > opts.SampleOverBytes && validCount > int64(opts.SampleFiles) {
			result.Sample = true
			chosen := selectSamplePositions(validCount, largestPos, opts.SampleFiles, opts.SampleSeed)
			for _, pos := range chosen {
				if _, rerr := validF.ReadAt(valBuf[:], pos*24); rerr != nil {
					return nil, rerr
				}
				ufileOff := int64(binary.LittleEndian.Uint64(valBuf[0:8]))
				sz := int64(binary.LittleEndian.Uint64(valBuf[8:16]))
				recIdx := int64(binary.LittleEndian.Uint64(valBuf[16:24]))
				pre, hasPre := cachedIdx[recIdx]
				if err := verifyOne(ufileOff, pre, sz, hasPre); err != nil {
					return nil, err
				}
			}
		} else {
			if _, err := validF.Seek(0, io.SeekStart); err != nil {
				return nil, err
			}
			vbr := bufio.NewReaderSize(validF, 64<<10)
			for i := int64(0); i < validCount; i++ {
				if _, rerr := io.ReadFull(vbr, valBuf[:]); rerr != nil {
					return nil, rerr
				}
				ufileOff := int64(binary.LittleEndian.Uint64(valBuf[0:8]))
				sz := int64(binary.LittleEndian.Uint64(valBuf[8:16]))
				recIdx := int64(binary.LittleEndian.Uint64(valBuf[16:24]))
				pre, hasPre := cachedIdx[recIdx]
				if err := verifyOne(ufileOff, pre, sz, hasPre); err != nil {
					return nil, err
				}
			}
		}
	} else {
		var offBuf [8]byte
		for i := int64(0); i < spilled.fileCount; i++ {
			if _, rerr := io.ReadFull(sbr, offBuf[:]); rerr != nil {
				return nil, rerr
			}
			ufileOff := int64(binary.LittleEndian.Uint64(offBuf[:]))
			if err := verifyOne(ufileOff, nil, 0, false); err != nil {
				return nil, err
			}
		}
	}

	result.Duration = time.Since(start)
	switch {
	case len(result.Failed) > 0:
		result.Outcome = DryRunFailed
	case spilled.metaProblemCount > 0 || len(result.MetaProblems) > 0:
		result.Outcome = DryRunLeftOff
	default:
		result.Outcome = DryRunAllCameBack
	}
	return result, nil
}

func selectSamplePositions(n, largest int64, k int, seed uint64) []int64 {
	if k <= 0 {
		return nil
	}
	if int64(k) >= n {
		out := make([]int64, n)
		for i := int64(0); i < n; i++ {
			out[i] = i
		}
		return out
	}
	if k == 1 {
		return []int64{largest}
	}
	var shift int64
	if seed != 0 {
		shift = 1 + int64(mixSampleSeed(seed)%uint64(n-1))
	}
	chosen := make([]int64, k)
	hasLargest := false
	for i := 0; i < k; i++ {
		pos := ((int64(i)*(n-1))/int64(k-1) + shift) % n
		chosen[i] = pos
		if pos == largest {
			hasLargest = true
		}
	}
	if shift != 0 {
		sort.Slice(chosen, func(i, j int) bool { return chosen[i] < chosen[j] })
	}
	if !hasLargest {
		bestSlot := 0
		bestDist := absInt64(chosen[0] - largest)
		for i := 1; i < k; i++ {
			if d := absInt64(chosen[i] - largest); d < bestDist {
				bestDist = d
				bestSlot = i
			}
		}
		chosen[bestSlot] = largest
		sort.Slice(chosen, func(i, j int) bool { return chosen[i] < chosen[j] })
	}
	return chosen
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// indexDataSize validates that EndOffsets in a dynamic index are non-decreasing
// and returns the recorded file size.
func indexDataSize(entries []chunkfmt.DynamicEntry) (int64, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	var prev uint64
	for _, e := range entries {
		if e.EndOffset < prev {
			return 0, errSizeMismatch
		}
		prev = e.EndOffset
	}
	if prev > math.MaxInt64 {
		return 0, errSizeMismatch
	}
	return int64(prev), nil
}

func addDryRunSize(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

// selectSampleFiles deterministically chooses k distinct files spread evenly
// across files (already sorted by path), always including the largest file.
func selectSampleFiles(files []indexedFile, k int) []indexedFile {
	return selectSampleFilesFrom(files, k, 0)
}

// selectSampleFilesFrom chooses k distinct files spread evenly across files
// (already sorted by path), always including the largest file, with positions
// shifted by an offset derived from seed. Seed 0 produces the unshifted grid.
func selectSampleFilesFrom(files []indexedFile, k int, seed uint64) []indexedFile {
	n := len(files)
	if k >= n {
		return files
	}
	if k <= 0 {
		return nil
	}
	largest := 0
	for i := 1; i < n; i++ {
		if files[i].size > files[largest].size {
			largest = i
		}
	}
	if k == 1 {
		return []indexedFile{files[largest]}
	}

	shift := 0
	if seed != 0 {
		shift = 1 + int(mixSampleSeed(seed)%uint64(n-1))
	}

	chosen := make([]int, k)
	hasLargest := false
	for i := 0; i < k; i++ {
		pos := (int((int64(i)*int64(n-1))/int64(k-1)) + shift) % n
		chosen[i] = pos
		if pos == largest {
			hasLargest = true
		}
	}
	if shift != 0 {
		sort.Ints(chosen)
	}
	if !hasLargest {
		bestSlot := 0
		bestDist := absInt(chosen[0] - largest)
		for i := 1; i < k; i++ {
			if d := absInt(chosen[i] - largest); d < bestDist {
				bestDist = d
				bestSlot = i
			}
		}
		chosen[bestSlot] = largest
		sort.Ints(chosen)
	}

	out := make([]indexedFile, k)
	for i, idx := range chosen {
		out[i] = files[idx]
	}
	return out
}

// mixSampleSeed avalanches a 64-bit seed (SplitMix64 finalizer) so sequential
// or coarse-grained timestamp seeds spread evenly across any file count.
func mixSampleSeed(z uint64) uint64 {
	z += 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

type chunkOffsetChecker struct {
	entries  []chunkfmt.DynamicEntry
	idx      int
	prevEnd  uint64
	mismatch bool
}

func (c *chunkOffsetChecker) Write(p []byte) (int, error) {
	if c.idx >= len(c.entries) {
		c.mismatch = true
		return len(p), nil
	}
	want := c.entries[c.idx].EndOffset - c.prevEnd
	if uint64(len(p)) != want {
		c.mismatch = true
	}
	c.prevEnd = c.entries[c.idx].EndOffset
	c.idx++
	return len(p), nil
}

func classifyDryRunError(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "404 Not Found") || strings.Contains(err.Error(), "chunk not found"):
		return "a piece is missing"
	case errors.Is(err, errSizeMismatch):
		return "size does not match"
	default:
		return "contents do not match the backup's record"
	}
}

// byteLimiter is a simple token-bucket rate limiter on bytes read per second.
// It starts empty (no initial burst spike) and caps accumulated idle credit at
// one second of throughput.
type byteLimiter struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newByteLimiter(bytesPerSec int64) *byteLimiter {
	r := float64(bytesPerSec)
	return &byteLimiter{
		rate:  r,
		burst: r,
		last:  time.Now(),
	}
}

func (b *byteLimiter) take(n int) {
	if n <= 0 || b.rate <= 0 {
		return
	}
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
	b.tokens -= float64(n)
	if b.tokens < 0 {
		wait := time.Duration((-b.tokens / b.rate) * float64(time.Second))
		if wait > 0 {
			time.Sleep(wait)
		}
		b.last = time.Now()
		b.tokens = 0
	}
}
