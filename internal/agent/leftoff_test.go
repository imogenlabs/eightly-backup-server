package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Windows fields a restore does not put back (by policy, or because it is not
// on Windows) are recorded as left off, with their path.
func TestWindowsFieldsNotPutBackAreLeftOff(t *testing.T) {
	fa := uint32(1)
	e := metaEntry{Path: "a/b.txt", Kind: kindFile, SD: []byte{1}, FA: &fa, CT: 5}
	res := &RestoreResult{}
	res.countWinWithheld(&e, metaPolicy{})
	if res.LeftOff[LeftWinSecurity] != 1 || res.LeftOff[LeftWinAttrs] != 1 || res.LeftOffPaths[LeftWinSecurity][0] != "a/b.txt" {
		t.Fatalf("left off: %v %v", res.LeftOff, res.LeftOffPaths)
	}
	res = &RestoreResult{}
	res.countWinWithheld(&e, metaPolicy{winSD: true, winAttrs: true})
	if res.LeftOffTotal() != 0 {
		t.Fatalf("put back, yet left off: %v", res.LeftOff)
	}
}

// An owner counts as left off only when the item ended up with another one;
// permissions count when they were not put back.
func TestOwnersAndPermissionsLeftOff(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, _ := f.Stat()
	uid, gid, ok := fileOwner(fi)
	if !ok {
		uid, gid = 1000, 1000 // Windows: any Unix owner is left off
	}
	mode := uint32(0o644)
	if runtime.GOOS != "windows" {
		same := metaEntry{Path: "same", Kind: kindFile, UID: &uid, GID: &gid, Mode: &mode}
		res := &RestoreResult{}
		if _, _, err := applyMeta(f, same, metaPolicy{perms: true}, res); err != nil {
			t.Fatal(err)
		}
		if res.LeftOffTotal() != 0 {
			t.Fatalf("own owner and permissions put back, yet left off: %v", res.LeftOff)
		}
	}
	other := uid + 1
	diff := metaEntry{Path: "diff", Kind: kindFile, UID: &other, GID: &gid, Mode: &mode}
	res := &RestoreResult{}
	if _, _, err := applyMeta(f, diff, metaPolicy{}, res); err != nil {
		t.Fatal(err)
	}
	if res.LeftOff[LeftOwners] != 1 || res.LeftOff[LeftPermissions] != 1 {
		t.Fatalf("another owner and no permissions: left off %v", res.LeftOff)
	}
}
