package agent

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// fileID names one file on one file system, whatever its name.
type fileID struct{ dev, ino uint64 }

// hardLinks tracks, during a backup, the files that have more than one name.
// The first name read is the leader; each later name is a candidate follower.
type hardLinks struct {
	leaders map[fileID]string   // file -> its first name
	sums    map[string][32]byte // name -> digest of its chunk list
	follow  map[string]string   // later name -> leader
}

// chunkSum is a short stand-in for a chunk list, to compare two names.
func chunkSum(entries []chunkfmt.DynamicEntry) [32]byte {
	h := sha256.New()
	var b [8]byte
	for _, e := range entries {
		binary.LittleEndian.PutUint64(b[:], e.EndOffset)
		h.Write(b[:])
		h.Write(e.Digest[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// noteHardLink is called once a file's index is uploaded. A file with one
// name is not tracked.
func (r *metaRecorder) noteHardLink(rel string, id fileID, links uint64, entries []chunkfmt.DynamicEntry) {
	r.noteHardLinkSum(rel, id, links, chunkSum(entries))
}

// noteHardLinkSum tracks a multi-name file using a content digest directly
// (used by sealed backups, where files share one stream rather than per-file indexes).
func (r *metaRecorder) noteHardLinkSum(rel string, id fileID, links uint64, sum [32]byte) {
	if r == nil || links < 2 {
		return
	}
	h := &r.hard
	if h.leaders == nil {
		h.leaders = map[fileID]string{}
		h.sums = map[string][32]byte{}
		h.follow = map[string]string{}
	}
	h.sums[rel] = sum
	if first, ok := h.leaders[id]; ok {
		h.follow[rel] = first
		return
	}
	h.leaders[id] = rel
}

// settleHardLinks marks, once the backup is read, each later name whose
// leader was uploaded in this backup with the same chunk list. A file that
// changed between two reads stays as separate files.
func (r *metaRecorder) settleHardLinks() {
	if r == nil {
		return
	}
	for i := range r.entries {
		e := &r.entries[i]
		leader, ok := r.hard.follow[e.Path]
		if !ok || e.Kind != kindFile || r.seen[leader] != kindFile {
			continue
		}
		if r.hard.sums[e.Path] == r.hard.sums[leader] {
			e.Hard = leader
		}
	}
}
