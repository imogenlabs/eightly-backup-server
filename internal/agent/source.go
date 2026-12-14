package agent

import "github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"

// RestoreSource reads a backup's snapshot list, manifest, index and metadata
// files, and chunks. Both the agent's HTTP client and a local datastore reader
// satisfy it, so a real restore and a server-side dry run execute the same
// restore code.
type RestoreSource interface {
	ListSnapshots(datastore, typ, id string) ([]string, error)
	GetManifest(datastore, typ, id, ts string) (*chunkfmt.Manifest, error)
	GetFile(datastore, typ, id, ts, filename string) ([]byte, error)
	GetChunk(datastore, digest string) ([]byte, error)
}

var _ RestoreSource = (*client)(nil)
