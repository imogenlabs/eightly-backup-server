package backup

import (
	"os"
	"testing"

	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
)

// TestMain drains the chunk-index cache after the suite. Uploads in these
// handler tests reach internal/backup's PutChunk -> recordChunk -> OpenChunkIndex,
// which caches a *sql.DB (and a connectionOpener goroutine) per datastore path.
// Each test uses a fresh temp dir, so without this teardown the cache leaks one
// DB + goroutine per test and the binary times out under -timeout.
func TestMain(m *testing.M) {
	code := m.Run()
	bkp.CloseAllChunkIndexes()
	os.Exit(code)
}
