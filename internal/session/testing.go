package session

import "github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"

// SetFinishFileSourceForTest installs a synthetic file-entry stream for Finish
// / FinishStream so scale tests can drive millions of manifest entries without
// creating millions of filesystem inodes.
func (sm *SessionManager) SetFinishFileSourceForTest(fn func(snapDir string) func(emit func(chunkfmt.ManifestFile) error) error) {
	sm.finishFileSource = fn
}
