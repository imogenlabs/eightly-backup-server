package backup

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// SnapshotDataSize is how many bytes of data a finished backup holds: the
// sizes of the disks and files its indexes describe, not of the index files
// themselves. The manifest's total_size is the latter, and it cannot be
// changed or extended: manifests are verified by re-encoding them, so a new
// field would fail verification on every agent and server already installed.
// So the size is read from the indexes: a .fidx header carries the image size,
// and a .didx's last entry ends at the end of the file it describes.
//
// A snapshot with no index.json is still uploading and holds no backup yet: 0.
// A finished snapshot never changes, so the answer is cached, keyed by the
// index.json modification time in case a snapshot is ever rewritten.
func SnapshotDataSize(snapDir string) int64 {
	info, err := os.Stat(filepath.Join(snapDir, "index.json"))
	if err != nil {
		return 0
	}
	if c, ok := dataSizeCache.Load(snapDir); ok {
		if e := c.(dataSizeEntry); e.mtime.Equal(info.ModTime()) {
			return e.size
		}
	}
	d, err := os.Open(snapDir)
	if err != nil {
		return 0
	}
	defer d.Close()

	var total int64
	complete := true
	for {
		entries, rerr := d.ReadDir(4096)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := strings.ToLower(e.Name())
			path := filepath.Join(snapDir, e.Name())
			var size int64
			ok := true
			switch {
			case strings.HasSuffix(name, ".fidx"):
				size, ok = fixedIndexDataSize(path)
			case strings.HasSuffix(name, ".didx"):
				size, ok = dynamicIndexDataSize(path)
			}
			complete = complete && ok
			total = AddSizes(total, size)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return 0
		}
	}
	// A read that failed may succeed next time, so only a full answer is kept.
	if complete {
		dataSizeCache.Store(snapDir, dataSizeEntry{mtime: info.ModTime(), size: total})
	}
	return total
}

// ForgetSnapshotSizes drops the cached sizes of snapshots under root that are
// not in keep, so backups removed by retention do not stay in memory.
func ForgetSnapshotSizes(root string, keep map[string]bool) {
	prefix := filepath.Clean(root) + string(filepath.Separator)
	dataSizeCache.Range(func(k, _ any) bool {
		if dir := k.(string); strings.HasPrefix(dir, prefix) && !keep[dir] {
			dataSizeCache.Delete(dir)
		}
		return true
	})
}

// AddSizes adds two sizes, stopping at maxSize instead of wrapping negative:
// the sizes come from uploaded indexes and are not trusted to be sane.
func AddSizes(a, b int64) int64 {
	if b > maxSize-a {
		return maxSize
	}
	return a + b
}

type dataSizeEntry struct {
	mtime time.Time
	size  int64
}

var dataSizeCache sync.Map

// fixedIndexDataSize reads the image size from a .fidx header; 0 when the file
// is not a .fidx. ok is false only when the file could not be read at all.
func fixedIndexDataSize(path string) (size int64, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	var head [28]byte
	if _, err := io.ReadFull(f, head[:]); err != nil {
		return 0, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	}
	if [8]byte(head[:8]) != FixedIndexMagic {
		return 0, true
	}
	return clampSize(binary.LittleEndian.Uint64(head[20:28])), true
}

// dynamicIndexDataSize reads the end offset of a .didx's last entry, in either
// layout on disk: headered (EBSDIDX1, a 4096-byte header, then 40-byte
// entries) or the bare entries an Eight.ly OS box uploads. A file that is
// neither, or has no entries (an empty file), is 0. ok is false only when the
// file could not be read.
func dynamicIndexDataSize(path string) (int64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, false
	}
	size := info.Size()
	var start int64
	var magic [8]byte
	if size >= int64(len(magic)) {
		if _, err := io.ReadFull(f, magic[:]); err != nil {
			return 0, false
		}
		if magic == chunkfmt.DynamicIndexMagic {
			start = dynamicIndexHeaderBytes
		}
	}
	body := size - start
	if body < dynamicIndexEntryBytes || body%dynamicIndexEntryBytes != 0 {
		return 0, true
	}
	var end [8]byte
	if _, err := f.ReadAt(end[:], size-dynamicIndexEntryBytes); err != nil {
		return 0, false
	}
	return clampSize(binary.LittleEndian.Uint64(end[:])), true
}

// The .didx layout, as written by chunkfmt.WriteDynamicIndex.
const (
	dynamicIndexHeaderBytes = 4096
	dynamicIndexEntryBytes  = 40
)

// maxSize is the largest size reported: far beyond any real disk, and small
// enough that a corrupt or hostile index cannot wrap a sum negative.
const maxSize = 1 << 62

func clampSize(v uint64) int64 {
	if v > maxSize {
		return maxSize
	}
	return int64(v)
}
