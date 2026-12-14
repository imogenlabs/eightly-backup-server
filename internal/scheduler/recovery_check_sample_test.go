package scheduler

import (
	"testing"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/agent"
)

func TestRecoveryCheckPassesNonZeroSampleSeed(t *testing.T) {
	s, store, _ := newJobFixture(t, t.Name())
	addSignedBackup(t, store.Path, "laptop", "2026-05-02T10:00:00Z", map[string][]byte{
		"docs/a.txt": []byte("hello world"),
		"docs/b.txt": []byte("second file"),
	})

	var seeds []uint64
	saved := dryRunRestore
	t.Cleanup(func() { dryRunRestore = saved })
	dryRunRestore = func(src agent.RestoreSource, opts agent.DryRunOptions) (*agent.DryRunResult, error) {
		seeds = append(seeds, opts.SampleSeed)
		return saved(src, opts)
	}

	s.runRecoveryCheck(store)
	time.Sleep(time.Millisecond)
	s.runRecoveryCheck(store)

	if len(seeds) != 2 {
		t.Fatalf("expected 2 DryRunRestore calls, got %d", len(seeds))
	}
	if seeds[0] == 0 || seeds[1] == 0 {
		t.Fatalf("expected non-zero SampleSeed on every recovery check, got %v", seeds)
	}
	if seeds[0] == seeds[1] {
		t.Fatalf("expected consecutive recovery checks to use different SampleSeed values, both were %d", seeds[0])
	}
}
