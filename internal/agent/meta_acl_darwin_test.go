package agent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func lsACL(t *testing.T, p string) string {
	t.Helper()
	out, err := exec.Command("ls", "-led", p).CombinedOutput()
	if err != nil {
		t.Fatalf("ls: %v %s", err, out)
	}
	// the first line holds the name, owner and date; the entries follow
	_, rest, _ := strings.Cut(string(out), "\n")
	return rest
}

func chmodACL(t *testing.T, p string, entries ...string) {
	t.Helper()
	// a "deny delete" entry would stop the temporary folder being removed
	t.Cleanup(func() { exec.Command("chmod", "-N", p).Run() })
	for _, e := range entries {
		args := []string{"+a", e, p}
		if out, err := exec.Command("chmod", args...).CombinedOutput(); err != nil {
			t.Skipf("this file system takes no access lists: %v %s", err, out)
		}
	}
}

func TestMacACLRoundTripFileAndFolder(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	folder := filepath.Join(dir, "d")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, folder} {
		chmodACL(t, p, "everyone deny delete", "group:everyone allow read,write")
		want := lsACL(t, p)
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		var got *string
		if p == file {
			got, _ = readACLFd(f)
		} else {
			got, _ = readACLPath(p)
		}
		if got == nil || *got == "" {
			t.Fatalf("%s: nothing read", p)
		}
		if err := clearACL(f); err != nil {
			t.Fatal(err)
		}
		if lsACL(t, p) != "" {
			t.Fatalf("%s: clear left %q", p, lsACL(t, p))
		}
		if g, _ := readACLFd(f); g == nil || *g != "" {
			t.Fatalf("%s: after clear, read %v, want empty", p, g)
		}
		if err := setACL(f, *got); err != nil {
			t.Fatal(err)
		}
		f.Close()
		if have := lsACL(t, p); have != want {
			t.Fatalf("%s: ls -le entries\n%s\nwant\n%s", p, have, want)
		}
	}
}

func TestMacNoACLIsEmptyNotAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(p)
	defer f.Close()
	if g, n := readACLFd(f); g == nil || *g != "" || n != 0 {
		t.Fatalf("read %v, unread %d; want empty and 0", g, n)
	}
	if g, n := readACLPath(p); g == nil || *g != "" || n != 0 {
		t.Fatalf("path: read %v, unread %d; want empty and 0", g, n)
	}
	// a real error is not "no list"
	if g, n := readACLPath(p + ".missing"); g != nil || n != 1 {
		t.Fatalf("missing path: read %v, unread %d; want nil and 1", g, n)
	}
}

// A path that is a link gives the link's own list, never its target's.
func TestMacACLByPathNeverFollowsALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t")
	link := filepath.Join(dir, "l")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("t", link); err != nil {
		t.Fatal(err)
	}
	chmodACL(t, target, "everyone allow read")
	if g, _ := readACLPath(link); g == nil || *g != "" {
		t.Fatalf("the link showed its target's list: %v", g)
	}
}

func TestMacACLNamingAMissingUserIsLeftOff(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(p, os.O_RDWR, 0)
	defer f.Close()
	err := setACL(f, "user:nosuchuserxyz:allow:read")
	if !errors.Is(err, errACLText) {
		t.Fatalf("err = %v, want errACLText", err)
	}
	res := &RestoreResult{}
	pol := metaPolicy{macACLs: true, perms: true}
	mode := uint32(0o644)
	applied, err := applyMacACL(f, metaEntry{Path: "x/f", Kind: kindFile, Mode: &mode, ACL: strp("user:nosuchuserxyz:allow:read")}, pol, res)
	if err != nil || applied || len(res.ACLsLeftOff) != 1 || res.ACLsLeftOff[0] != "x/f" {
		t.Fatalf("applied=%v err=%v left off=%v", applied, err, res.ACLsLeftOff)
	}
}

// A file that had no list, made in a folder whose list is inherited, comes
// back with none; and one whose list is withheld loses the inherited one too.
func TestMacACLInheritedIsClearedWhenTheBackupHadNone(t *testing.T) {
	dir := t.TempDir()
	chmodACL(t, dir, "everyone allow read,write,file_inherit")
	for name, pol := range map[string]metaPolicy{
		"had none":  {perms: true, macACLs: true},
		"withheld":  {perms: true},
		"read none": {perms: true, macACLs: true},
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_"))
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if lsACL(t, p) == "" {
			f.Close()
			t.Skip("the folder's list was not inherited here")
		}
		mode := uint32(0o644)
		entry := metaEntry{Path: name, Kind: kindFile, Mode: &mode, ACL: strp("")}
		if name == "withheld" {
			entry.ACL = strp("!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:read\n")
		}
		if _, _, err := applyMeta(f, entry, pol, &RestoreResult{}); err != nil {
			t.Fatal(err)
		}
		f.Close()
		if got := lsACL(t, p); got != "" {
			t.Errorf("%s: still has %q", name, got)
		}
	}
	// not read: nothing is cleared
	p := filepath.Join(dir, "unread")
	f, _ := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o644)
	defer f.Close()
	mode := uint32(0o644)
	if _, _, err := applyMeta(f, metaEntry{Path: "unread", Kind: kindFile, Mode: &mode}, metaPolicy{perms: true, macACLs: true}, &RestoreResult{}); err != nil {
		t.Fatal(err)
	}
	if lsACL(t, p) == "" {
		t.Error("an item whose list was never read lost the inherited one")
	}
}
