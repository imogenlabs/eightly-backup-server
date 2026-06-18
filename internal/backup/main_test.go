package backup

import (
	"os"
	"testing"
)

// TestMain drains the package-global chunk-index cache after the suite so the
// per-path *sql.DB handles (and their connectionOpener goroutines) opened by
// PutChunk -> recordChunk -> OpenChunkIndex do not leak across the binary. Tests
// use a fresh temp dir per case, so without this the cache grows one open DB and
// one goroutine per test and the binary eventually starves.
func TestMain(m *testing.M) {
	code := m.Run()
	CloseAllChunkIndexes()
	os.Exit(code)
}
