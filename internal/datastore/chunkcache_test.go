package datastore

import (
	"sync/atomic"
	"testing"
	"time"
)

// newTestCache wires a cache to a scan the test controls, so "the request path
// never waits for a scan" can be asserted with a scan that would block forever.
func newTestCache(scan func(string) (int64, int64)) (*chunkStatsCache, chan struct{}) {
	done := make(chan struct{})
	return &chunkStatsCache{
		entries:   map[string]chunkStats{},
		inFlight:  map[string]bool{},
		scan:      scan,
		timeNow:   time.Now,
		scanDoneC: done,
	}, done
}

func waitForScan(t *testing.T, c *chunkStatsCache, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("background scan never completed")
	}
}

func TestGetNeverBlocksOnTheScan(t *testing.T) {
	release := make(chan struct{})
	c, _ := newTestCache(func(string) (int64, int64) {
		<-release // a scan that hangs for as long as the test allows
		return 1, 1
	})

	start := time.Now()
	got := c.get("/store")
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("get blocked for %s; it must return immediately", elapsed)
	}
	if got.computed {
		t.Error("a store with no finished scan must report computed=false, not a zero measurement")
	}
	close(release)
}

func TestConcurrentCallersScanOnce(t *testing.T) {
	var scans int64
	c, done := newTestCache(func(string) (int64, int64) {
		atomic.AddInt64(&scans, 1)
		return 7, 700
	})

	for i := 0; i < 50; i++ {
		c.get("/store")
	}
	waitForScan(t, c, done)

	if n := atomic.LoadInt64(&scans); n != 1 {
		t.Fatalf("50 concurrent callers triggered %d scans, want 1", n)
	}
}

func TestFreshEntryIsServedWithoutRescanning(t *testing.T) {
	var scans int64
	c, done := newTestCache(func(string) (int64, int64) {
		atomic.AddInt64(&scans, 1)
		return 42, 4200
	})

	c.get("/store")
	waitForScan(t, c, done)

	got := c.get("/store")
	if !got.computed || got.count != 42 || got.bytes != 4200 {
		t.Fatalf("cached measurement not served back: %+v", got)
	}
	// A dashboard polling every 5s must not put the box back to work.
	for i := 0; i < 20; i++ {
		c.get("/store")
	}
	if n := atomic.LoadInt64(&scans); n != 1 {
		t.Fatalf("polling a fresh entry caused %d scans, want 1", n)
	}
}

func TestStaleEntryRefreshesInBackgroundAndKeepsServingTheOldValue(t *testing.T) {
	var scans int64
	c, done := newTestCache(func(string) (int64, int64) {
		n := atomic.AddInt64(&scans, 1)
		return n, n * 100
	})

	c.get("/store")
	waitForScan(t, c, done)

	// Age the entry past the TTL.
	c.mu.Lock()
	e := c.entries["/store"]
	e.at = e.at.Add(-2 * chunkStatsTTL)
	c.entries["/store"] = e
	done = c.scanDoneC
	c.mu.Unlock()

	got := c.get("/store")
	if got.count != 1 {
		t.Fatalf("stale read returned %d; the previous measurement must be served while refreshing", got.count)
	}
	waitForScan(t, c, done)

	if got := c.get("/store"); got.count != 2 {
		t.Fatalf("after the background refresh the new measurement should be served, got %d", got.count)
	}
}
