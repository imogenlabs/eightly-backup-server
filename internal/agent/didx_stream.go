package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// streamingFileSource is optionally implemented by RestoreSource (both *client
// and *backup.DryRunSource) to stream arbitrarily large .didx index files
// without buffering them completely in memory (EBS-248).
type streamingFileSource interface {
	GetFileStream(datastore, typ, id, ts, filename string) (io.ReadCloser, error)
}

// inlineIndexReadLimit is the byte size below which openValidatedIndexStream
// keeps a .didx in memory (avoiding temp-file overhead for small files). Any
// larger .didx streams to a temp file and is iterated 40 bytes at a time.
const inlineIndexReadLimit = 256 << 10

type validatedIndexStream struct {
	inline  []chunkfmt.DynamicEntry
	tmpFile *os.File
	tmpPath string
}

func (v *validatedIndexStream) IsInline() bool { return v.tmpFile == nil }

func (v *validatedIndexStream) InlineEntries() []chunkfmt.DynamicEntry { return v.inline }

func (v *validatedIndexStream) Close() error {
	if v == nil || v.tmpFile == nil {
		return nil
	}
	err := v.tmpFile.Close()
	_ = os.Remove(v.tmpPath)
	v.tmpFile = nil
	v.tmpPath = ""
	return err
}

func (v *validatedIndexStream) ForEach(fn func(chunkfmt.DynamicEntry) error) error {
	if v.tmpFile == nil {
		for _, e := range v.inline {
			if err := fn(e); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := v.tmpFile.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return chunkfmt.StreamDynamicIndex(bufio.NewReaderSize(v.tmpFile, 64<<10), fn)
}

func (v *validatedIndexStream) DataSize() (int64, error) {
	if v.tmpFile == nil {
		return indexDataSize(v.inline)
	}
	var prev uint64
	if err := v.ForEach(func(e chunkfmt.DynamicEntry) error {
		if e.EndOffset < prev || e.EndOffset > math.MaxInt64 {
			return errSizeMismatch
		}
		prev = e.EndOffset
		return nil
	}); err != nil {
		return 0, err
	}
	return int64(prev), nil
}

func (v *validatedIndexStream) EntryHash() ([32]byte, error) {
	if v.tmpFile == nil {
		return hashDynamicEntries(v.inline), nil
	}
	h := sha256.New()
	var buf [8]byte
	if err := v.ForEach(func(e chunkfmt.DynamicEntry) error {
		binary.LittleEndian.PutUint64(buf[:], e.EndOffset)
		h.Write(buf[:])
		h.Write(e.Digest[:])
		return nil
	}); err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// openValidatedIndexStream downloads f's .didx, verifies its SHA-256 against
// f.csum, and validates its structure. Small indexes stay inline; large indexes
// (>256 KiB, including >128 MiB multi-million-entry indexes) spill to tmpDir
// and stream in O(1) RAM.
func openValidatedIndexStream(src RestoreSource, ds, typ, id, ts string, f restoreFile, tmpDir string) (*validatedIndexStream, error) {
	ss, ok := src.(streamingFileSource)
	if !ok {
		entries, err := getValidatedIndex(src, ds, typ, id, ts, f)
		if err != nil {
			return nil, err
		}
		return &validatedIndexStream{inline: entries}, nil
	}

	rc, err := ss.GetFileStream(ds, typ, id, ts, f.name)
	if err != nil {
		return nil, fmt.Errorf("download index %s: %w", f.name, err)
	}
	defer rc.Close()

	h := sha256.New()
	tr := io.TeeReader(rc, h)
	prefix, err := io.ReadAll(io.LimitReader(tr, inlineIndexReadLimit+1))
	if err != nil {
		return nil, fmt.Errorf("download index %s: %w", f.name, err)
	}
	if len(prefix) <= inlineIndexReadLimit {
		if f.csum != "" {
			if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, f.csum) {
				return nil, fmt.Errorf("refusing to restore %s: %w", f.rel, errIndexMismatch)
			}
		}
		entries, perr := chunkfmt.ParseDynamicIndex(prefix)
		if perr != nil {
			return nil, fmt.Errorf("parse index %s: %w", f.name, perr)
		}
		return &validatedIndexStream{inline: entries}, nil
	}

	// Spill large index to disk so memory stays bounded.
	tf, err := os.CreateTemp(tmpDir, "didx-stream-*.bin")
	if err != nil {
		return nil, err
	}
	tmpPath := tf.Name()
	cleanupTmp := func() {
		tf.Close()
		os.Remove(tmpPath)
	}
	bw := bufio.NewWriterSize(tf, 64<<10)
	if _, err := bw.Write(prefix); err != nil {
		cleanupTmp()
		return nil, err
	}
	prefix = nil
	if _, err := io.CopyBuffer(bw, tr, make([]byte, 64<<10)); err != nil {
		cleanupTmp()
		return nil, fmt.Errorf("download index %s: %w", f.name, err)
	}
	if err := bw.Flush(); err != nil {
		cleanupTmp()
		return nil, err
	}
	if f.csum != "" {
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, f.csum) {
			cleanupTmp()
			return nil, fmt.Errorf("refusing to restore %s: %w", f.rel, errIndexMismatch)
		}
	}
	v := &validatedIndexStream{tmpFile: tf, tmpPath: tmpPath}
	// Validate format upfront so callers see parse errors immediately.
	if err := v.ForEach(nil); err != nil {
		v.Close()
		return nil, fmt.Errorf("parse index %s: %w", f.name, err)
	}
	return v, nil
}

// writeChunksStream writes every chunk named by idx into w in O(1) RAM.
// It retains the single most recently fetched chunk so consecutive identical
// chunks (such as zero blocks in a large sparse VM disk) are not re-fetched.
func writeChunksStream(w io.Writer, idx *validatedIndexStream, fetch func(digest string) ([]byte, error)) (int64, error) {
	if idx.IsInline() {
		return writeChunks(w, idx.InlineEntries(), fetch)
	}
	var (
		total      int64
		hasLast    bool
		lastDigest [32]byte
		lastData   []byte
	)
	err := idx.ForEach(func(e chunkfmt.DynamicEntry) error {
		var data []byte
		if hasLast && e.Digest == lastDigest {
			data = lastData
		} else {
			var ferr error
			data, ferr = fetch(hex.EncodeToString(e.Digest[:]))
			if ferr != nil {
				return ferr
			}
			hasLast = true
			lastDigest = e.Digest
			lastData = data
		}
		n, werr := w.Write(data)
		total += int64(n)
		return werr
	})
	return total, err
}

// writeChunksStreamChecked verifies each chunk's cumulative EndOffset matches
// the written bytes while streaming into w.
func writeChunksStreamChecked(w io.Writer, idx *validatedIndexStream, fetch func(digest string) ([]byte, error)) (int64, bool, error) {
	var (
		total    int64
		mismatch bool
	)
	err := idx.ForEach(func(e chunkfmt.DynamicEntry) error {
		data, ferr := fetch(hex.EncodeToString(e.Digest[:]))
		if ferr != nil {
			return ferr
		}
		n, werr := w.Write(data)
		total += int64(n)
		if uint64(total) != e.EndOffset {
			mismatch = true
		}
		return werr
	})
	return total, mismatch, err
}

// verifyRestoredFileStream reads back rel from root and confirms its size and
// every chunk slice's SHA-256 match idx in O(1) RAM.
func verifyRestoredFileStream(root *os.Root, rel string, idx *validatedIndexStream) (int64, error) {
	if idx.IsInline() {
		return verifyRestoredFile(root, rel, idx.InlineEntries())
	}
	expectedSize, err := idx.DataSize()
	if err != nil {
		return 0, err
	}
	name := filepath.FromSlash(rel)
	fi, err := root.Lstat(name)
	if err != nil {
		return 0, fmt.Errorf("missing restored file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("expected regular file, got mode %v", fi.Mode())
	}
	if fi.Size() != expectedSize {
		return 0, fmt.Errorf("size %d does not match backup size %d", fi.Size(), expectedSize)
	}
	fh, err := root.Open(name)
	if err != nil {
		return 0, fmt.Errorf("open restored file: %w", err)
	}
	defer fh.Close()

	var prevEnd uint64
	h := sha256.New()
	if err := idx.ForEach(func(e chunkfmt.DynamicEntry) error {
		wantLen := e.EndOffset - prevEnd
		if wantLen > math.MaxInt64 {
			return errSizeMismatch
		}
		h.Reset()
		n, cerr := io.CopyN(h, fh, int64(wantLen))
		if cerr != nil || uint64(n) != wantLen {
			return fmt.Errorf("short read verifying contents: %w", cerr)
		}
		if !bytes.Equal(h.Sum(nil), e.Digest[:]) {
			return errors.New("restored file contents do not match the backup's checksum")
		}
		prevEnd = e.EndOffset
		return nil
	}); err != nil {
		return 0, err
	}
	var extra [1]byte
	if n, _ := fh.Read(extra[:]); n > 0 {
		return 0, errors.New("restored file has trailing bytes beyond the backup index")
	}
	return expectedSize, nil
}
