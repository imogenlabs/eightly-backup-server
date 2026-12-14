package agent

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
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

	prep, err := prepareRestore(src, prepareOptions{
		Datastore:  opts.Datastore,
		BackupType: opts.BackupType,
		BackupID:   opts.BackupID,
		BackupTime: opts.BackupTime,
		MasterKey:  opts.MasterKey,
		RequireKey: true,
		KeepLinks:  true,
	})
	if err != nil {
		return nil, err
	}

	files := append([]restoreFile(nil), prep.files...)
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })

	metaProblems := append([]string(nil), prep.metaProblems...)
	var notes []string
	for _, c := range findCaseFoldClashes(prep.plan) {
		notes = append(notes, fmt.Sprintf("%q and %q differ only in case: they cannot both be restored onto a file system that ignores case", c.first, c.second))
	}

	result := &DryRunResult{
		FilesTotal:      int64(len(files)),
		MetadataEntries: len(prep.meta),
		MetaProblems:    metaProblems,
		Notes:           notes,
		hasMetadata:     prep.meta != nil,
	}

	var toCheck []indexedFile
	if opts.SampleOverBytes > 0 && opts.SampleFiles > 0 {
		var (
			valid         []indexedFile
			realTotalSize int64
			cachedCount   int
		)
		for _, f := range files {
			entries, idxErr := getValidatedIndex(src, opts.Datastore, prep.backupType, opts.BackupID, prep.timestamp, f)
			if idxErr != nil {
				result.FilesChecked++
				result.Failed = append(result.Failed, DryRunFailure{Path: f.rel, Reason: classifyDryRunError(idxErr)})
				continue
			}
			size, serr := indexDataSize(entries)
			if serr != nil {
				result.FilesChecked++
				result.Failed = append(result.Failed, DryRunFailure{Path: f.rel, Reason: classifyDryRunError(serr)})
				continue
			}
			realTotalSize = addDryRunSize(realTotalSize, size)
			item := indexedFile{file: f, size: size}
			if cachedCount+len(entries) <= maxCachedIndexEntries {
				item.entries = entries
				item.cached = true
				cachedCount += len(entries)
			}
			valid = append(valid, item)
		}
		if realTotalSize > opts.SampleOverBytes && len(valid) > opts.SampleFiles {
			result.Sample = true
			toCheck = selectSampleFilesFrom(valid, opts.SampleFiles, opts.SampleSeed)
		} else {
			toCheck = valid
		}
	} else {
		toCheck = make([]indexedFile, len(files))
		for i, f := range files {
			toCheck[i] = indexedFile{file: f}
		}
	}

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

	for _, item := range toCheck {
		result.FilesChecked++
		entries := item.entries
		expectedSize := item.size
		if !item.cached {
			var idxErr error
			entries, idxErr = getValidatedIndex(src, opts.Datastore, prep.backupType, opts.BackupID, prep.timestamp, item.file)
			if idxErr != nil {
				result.Failed = append(result.Failed, DryRunFailure{Path: item.file.rel, Reason: classifyDryRunError(idxErr)})
				continue
			}
			var serr error
			expectedSize, serr = indexDataSize(entries)
			if serr != nil {
				result.Failed = append(result.Failed, DryRunFailure{Path: item.file.rel, Reason: classifyDryRunError(serr)})
				continue
			}
		}

		hasher := sha256.New()
		oc := &chunkOffsetChecker{entries: entries}
		written, werr := writeChunks(io.MultiWriter(io.Discard, hasher, oc), entries, fetch)
		if werr != nil {
			result.Failed = append(result.Failed, DryRunFailure{Path: item.file.rel, Reason: classifyDryRunError(werr)})
			continue
		}
		_ = hasher.Sum(nil)
		if written != expectedSize || oc.mismatch || oc.idx != len(entries) {
			result.Failed = append(result.Failed, DryRunFailure{Path: item.file.rel, Reason: "size does not match"})
			continue
		}
		result.BytesChecked += written
	}

	result.Duration = time.Since(start)
	switch {
	case len(result.Failed) > 0:
		result.Outcome = DryRunFailed
	case len(result.MetaProblems) > 0:
		result.Outcome = DryRunLeftOff
	default:
		result.Outcome = DryRunAllCameBack
	}
	return result, nil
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
