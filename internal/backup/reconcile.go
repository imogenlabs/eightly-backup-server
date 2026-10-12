package backup

import "os"

// ReconcileChunkIndex records every chunk that is on disk but has no row in the
// chunk index, and returns how many it added.
//
// A chunk write succeeds even when its index registration fails (recordChunk is
// best effort, so a backup is never failed by the index). Status counts from the
// index, so such a chunk was on disk and missing from the figure. The
// directories are the ground truth; this brings the index back to them.
func ReconcileChunkIndex(datastorePath string) (int, error) {
	cs := NewChunkStore(datastorePath)
	if !cs.IsInitialized() {
		return 0, nil
	}
	idx, err := OpenChunkIndex(datastorePath)
	if err != nil {
		return 0, err
	}
	onDisk, err := cs.ListAllDigests()
	if err != nil {
		return 0, err
	}
	known, err := idx.digests()
	if err != nil {
		return 0, err
	}
	added := 0
	for _, d := range onDisk {
		if _, ok := known[d]; ok {
			continue
		}
		var size int64
		if p, perr := cs.chunkPath(d); perr == nil {
			if info, serr := os.Stat(p); serr == nil {
				size = info.Size()
			}
		}
		if err := idx.AddChunk(d, size); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

func (ci *ChunkIndex) digests() (map[string]struct{}, error) {
	rows, err := ci.db.Query(`SELECT digest FROM chunks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out[d] = struct{}{}
	}
	return out, rows.Err()
}
