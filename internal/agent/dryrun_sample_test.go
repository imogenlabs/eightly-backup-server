package agent

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func makeIndexedFiles(n, largestIdx int) []indexedFile {
	out := make([]indexedFile, n)
	for i := 0; i < n; i++ {
		sz := int64(100 + (i % 50))
		if i == largestIdx {
			sz = 1_000_000
		}
		out[i] = indexedFile{
			file: restoreFile{rel: fmt.Sprintf("data/file_%04d.bin", i)},
			size: sz,
		}
	}
	return out
}

func assertValidSample(t *testing.T, got []indexedFile, wantCount int, largestPath string) {
	t.Helper()
	if len(got) != wantCount {
		t.Fatalf("len(sample) = %d, want %d", len(got), wantCount)
	}
	seen := make(map[string]bool, len(got))
	foundLargest := false
	for i, item := range got {
		p := item.file.rel
		if seen[p] {
			t.Fatalf("duplicate file in sample: %q", p)
		}
		seen[p] = true
		if i > 0 && got[i-1].file.rel >= p {
			t.Fatalf("sample not in strictly sorted path order at index %d: %q >= %q", i, got[i-1].file.rel, p)
		}
		if p == largestPath {
			foundLargest = true
		}
	}
	if !foundLargest {
		t.Fatalf("largest file %q missing from sample", largestPath)
	}
}

func samplePaths(items []indexedFile) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.file.rel
	}
	return out
}

func TestSelectSampleFilesFrom_DifferentSeedsDifferAndIncludeLargest(t *testing.T) {
	const (
		n          = 1000
		k          = 50
		largestIdx = 333
	)
	files := makeIndexedFiles(n, largestIdx)
	largestPath := files[largestIdx].file.rel

	s0 := selectSampleFilesFrom(files, k, 0)
	s1 := selectSampleFilesFrom(files, k, 1)

	assertValidSample(t, s0, k, largestPath)
	assertValidSample(t, s1, k, largestPath)

	if reflect.DeepEqual(samplePaths(s0), samplePaths(s1)) {
		t.Fatalf("seeds 0 and 1 selected the exact same %d files", k)
	}
}

func TestSelectSampleFilesFrom_CoverageGrowsAcrossSeeds(t *testing.T) {
	const (
		n          = 1000
		k          = 50
		largestIdx = 333
		seedCount  = 20
		minUnion   = 300
	)
	files := makeIndexedFiles(n, largestIdx)
	largestPath := files[largestIdx].file.rel

	union := make(map[string]bool)
	for seed := uint64(0); seed < seedCount; seed++ {
		got := selectSampleFilesFrom(files, k, seed)
		assertValidSample(t, got, k, largestPath)
		for _, item := range got {
			union[item.file.rel] = true
		}
	}
	if len(union) < minUnion {
		t.Fatalf("union across %d sequential seeds = %d files, want at least %d", seedCount, len(union), minUnion)
	}

	// Also verify microsecond-aligned timestamp seeds (multiples of 1000 ns)
	// still rotate coverage when n = 1000.
	tsUnion := make(map[string]bool)
	const baseNS uint64 = 1_700_000_000_000_000_000
	for i := uint64(0); i < seedCount; i++ {
		got := selectSampleFilesFrom(files, k, baseNS+i*1000)
		assertValidSample(t, got, k, largestPath)
		for _, item := range got {
			tsUnion[item.file.rel] = true
		}
	}
	if len(tsUnion) < minUnion {
		t.Fatalf("union across %d microsecond-stepped seeds = %d files, want at least %d", seedCount, len(tsUnion), minUnion)
	}
}

func TestSelectSampleFilesFrom_EdgeCasesAndSeedZeroMatchesExisting(t *testing.T) {
	// k >= n returns every file, regardless of seed.
	small := makeIndexedFiles(10, 4)
	for _, k := range []int{10, 15} {
		for _, seed := range []uint64{0, 1, 99} {
			got := selectSampleFilesFrom(small, k, seed)
			if !reflect.DeepEqual(got, small) {
				t.Fatalf("k=%d seed=%d: got %d files, want all %d unchanged", k, seed, len(got), len(small))
			}
		}
	}

	// k == 1 returns only the largest file, regardless of seed.
	for _, seed := range []uint64{0, 1, 42} {
		got := selectSampleFilesFrom(small, 1, seed)
		if len(got) != 1 || got[0].file.rel != small[4].file.rel {
			t.Fatalf("k=1 seed=%d: got %+v, want only %q", seed, samplePaths(got), small[4].file.rel)
		}
	}

	// Seed 0 must match selectSampleFiles exactly across multiple sizes and largest positions.
	cases := []struct {
		n          int
		k          int
		largestIdx int
	}{
		{n: 5, k: 2, largestIdx: 0},
		{n: 10, k: 3, largestIdx: 6},
		{n: 25, k: 5, largestIdx: 24},
		{n: 100, k: 17, largestIdx: 50},
		{n: 1000, k: 50, largestIdx: 333},
	}
	for _, tc := range cases {
		files := makeIndexedFiles(tc.n, tc.largestIdx)
		want := selectSampleFiles(files, tc.k)
		got := selectSampleFilesFrom(files, tc.k, 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("n=%d k=%d largest=%d: seed 0 diverged from selectSampleFiles:\ngot  %v\nwant %v",
				tc.n, tc.k, tc.largestIdx, samplePaths(got), samplePaths(want))
		}
	}
}

func TestSelectSampleFiles_SeedZeroPinsOriginalFormula(t *testing.T) {
	// Independent expected indices worked out from pos = i*(n-1)/(k-1) with
	// the largest file replacing the nearest slot (earlier slot on a tie).
	cases := []struct {
		name        string
		n           int
		k           int
		largestIdx  int
		wantIndices []int
	}{
		{
			// grid [0, 4, 9]; largest=6 is closest to 4 (|4-6|=2 < |9-6|=3)
			name:        "n=10 k=3 largest=6 replaces middle slot",
			n:           10,
			k:           3,
			largestIdx:  6,
			wantIndices: []int{0, 6, 9},
		},
		{
			// grid [0, 6, 12, 18, 24]; largest=17 is closest to 18 (|18-17|=1)
			name:        "n=25 k=5 largest=17 replaces slot 3",
			n:           25,
			k:           5,
			largestIdx:  17,
			wantIndices: []int{0, 6, 12, 17, 24},
		},
		{
			// grid [0, 3, 6, 10]; largest=8 ties between 6 and 10 (dist 2), earlier slot 2 wins
			name:        "n=11 k=4 largest=8 tie goes to earlier slot",
			n:           11,
			k:           4,
			largestIdx:  8,
			wantIndices: []int{0, 3, 8, 10},
		},
		{
			// grid [0, 4, 9]; largest=4 is already on the grid
			name:        "n=10 k=3 largest=4 already on grid",
			n:           10,
			k:           3,
			largestIdx:  4,
			wantIndices: []int{0, 4, 9},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := makeIndexedFiles(tc.n, tc.largestIdx)
			wantPaths := make([]string, len(tc.wantIndices))
			for i, idx := range tc.wantIndices {
				wantPaths[i] = files[idx].file.rel
			}
			for _, got := range []struct {
				label string
				items []indexedFile
			}{
				{label: "selectSampleFiles", items: selectSampleFiles(files, tc.k)},
				{label: "selectSampleFilesFrom(seed=0)", items: selectSampleFilesFrom(files, tc.k, 0)},
			} {
				gotPaths := samplePaths(got.items)
				if !reflect.DeepEqual(gotPaths, wantPaths) {
					t.Fatalf("%s: got %v, want %v", got.label, gotPaths, wantPaths)
				}
			}
		})
	}
}

func TestDryRunRestore_SampleSeedRotatesCheckedFiles(t *testing.T) {
	const (
		n          = 20
		k          = 4
		largestIdx = 7
	)
	files := map[string]string{}
	meta := []metaEntry{{Path: "data", Kind: kindDir, Mode: u32(0o755)}}
	for i := 0; i < n; i++ {
		rel := filepath.ToSlash(filepath.Join("data", fmt.Sprintf("file_%02d.bin", i)))
		body := fmt.Sprintf("body-%02d-", i) + strings.Repeat("x", 150)
		if i == largestIdx {
			body = strings.Repeat("L", 5000)
		}
		files[rel] = body
		meta = append(meta, metaEntry{Path: rel, Kind: kindFile, Mode: u32(0o644)})
	}
	b := metaBackup{files: files, meta: meta}
	srv := b.server(t)
	key := signedManifest(t, srv.manifest)
	largestDig := hexDigest(sha256.Sum256([]byte(files[fmt.Sprintf("data/file_%02d.bin", largestIdx)])))

	runWithSeed := func(seed uint64) (*DryRunResult, []string) {
		src := &memRestoreSource{srv: srv}
		res, err := DryRunRestore(src, DryRunOptions{
			Datastore:       "ds",
			BackupID:        "host1",
			BackupTime:      "2026-01-01T00:00:00Z",
			MasterKey:       key,
			SampleOverBytes: 2000,
			SampleFiles:     k,
			SampleSeed:      seed,
		})
		if err != nil {
			t.Fatalf("DryRunRestore(seed=%d): %v", seed, err)
		}
		return res, src.chunkCalls
	}

	res0, chunks0 := runWithSeed(0)
	res1, chunks1 := runWithSeed(1)

	for name, res := range map[string]*DryRunResult{"seed=0": res0, "seed=1": res1} {
		if !res.Sample || res.FilesChecked != k || res.FilesTotal != n || res.Outcome != DryRunAllCameBack {
			t.Fatalf("%s: unexpected result: %+v", name, res)
		}
	}
	foundLargest := false
	for _, d := range chunks1 {
		if d == largestDig {
			foundLargest = true
			break
		}
	}
	if !foundLargest {
		t.Fatalf("seed=1 did not sample largest file chunk %s; got %v", largestDig, chunks1)
	}
	if reflect.DeepEqual(chunks0, chunks1) {
		t.Fatalf("seed=0 and seed=1 checked the exact same chunks: %v", chunks0)
	}
}
