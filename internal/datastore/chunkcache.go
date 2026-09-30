package datastore

import (
	"sync"
	"time"
)

// Counting a datastore's chunks means reading all 65536 shard directories, which
// costs seconds of CPU on a real store. Callers ask for it far more often than it
// changes — the dashboard polls, and every datastore status page wants it too — so
// a scan per request pegged small boxes for as long as anyone had a page open
// (EBS-178).
//
// The scan now happens at most once per chunkStatsTTL per datastore, off the
// request path. A request never waits for it: whatever was last measured comes
// back immediately alongside the time it was measured, and a stale entry triggers
// a refresh in the background. A datastore nobody has scanned yet reports
// Computed=false rather than a zero that reads like an empty store.
const chunkStatsTTL = 5 * time.Minute

type chunkStats struct {
	count    int64
	bytes    int64
	at       time.Time
	computed bool
}

type chunkStatsCache struct {
	mu        sync.Mutex
	entries   map[string]chunkStats
	inFlight  map[string]bool
	scan      func(string) (int64, int64)
	timeNow   func() time.Time
	scanDoneC chan struct{} // tests only: closed-and-replaced after each refresh
}

var chunkCache = &chunkStatsCache{
	entries:  map[string]chunkStats{},
	inFlight: map[string]bool{},
	scan:     scanChunkStats,
	timeNow:  time.Now,
}

// get returns the last measurement for a datastore and starts a refresh when it
// is missing or older than the TTL. It never blocks on the scan.
func (c *chunkStatsCache) get(path string) chunkStats {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry := c.entries[path]
	fresh := entry.computed && c.timeNow().Sub(entry.at) < chunkStatsTTL
	if !fresh && !c.inFlight[path] {
		c.inFlight[path] = true
		go c.refresh(path)
	}
	return entry
}

func (c *chunkStatsCache) refresh(path string) {
	count, bytes := c.scan(path)

	c.mu.Lock()
	c.entries[path] = chunkStats{count: count, bytes: bytes, at: c.timeNow(), computed: true}
	delete(c.inFlight, path)
	if c.scanDoneC != nil {
		close(c.scanDoneC)
		c.scanDoneC = make(chan struct{})
	}
	c.mu.Unlock()
}
