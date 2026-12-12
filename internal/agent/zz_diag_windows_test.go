//go:build windows

package agent

import (
	"path/filepath"
	"testing"
)

// Temporary diagnostic for the CI runner (removed in the next commit).
func TestZZDiagFolderBeforeFinish(t *testing.T) {
	e := savedFolder(t, "docs")
	s := winBackup(t, map[string]string{"trigger": "data"}, []metaEntry{e}, machineID())
	cfg := newRestoreTest(t, s)
	cfg.MasterKey = signedManifest(t, s.manifest)
	dest := t.TempDir()
	p := filepath.Join(dest, e.Path)
	withHooks(t, nil, func() { t.Logf("DIAG before finish: %s", sddl(t, p)) })
	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, func(m string) { t.Logf("DIAG log: %s", m) })
	t.Errorf("DIAG err=%v res=%+v user=%s after=%s", err, res, curUserSID(t), sddl(t, p))
}
