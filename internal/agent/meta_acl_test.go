package agent

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func strp(s string) *string { return &s }

// "ma" keeps three states apart: not read, read and empty, and a list.
func TestMacACLKeepsNotReadEmptyAndTextApart(t *testing.T) {
	text := "!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete\n"
	in := []metaEntry{
		{Path: "unread", Kind: kindFile},
		{Path: "none", Kind: kindFile, ACL: strp("")},
		{Path: "some", Kind: kindFile, ACL: strp(text)},
	}
	parts, err := encodeMeta("darwin", in)
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := decodeMeta(strings.NewReader(string(parts[0])))
	if err != nil {
		t.Fatal(err)
	}
	if out["unread"].ACL != nil {
		t.Error("an unread list came back as read")
	}
	if g := out["none"].ACL; g == nil || *g != "" {
		t.Errorf("an empty list came back as %v", g)
	}
	if g := out["some"].ACL; g == nil || *g != text {
		t.Errorf("the list changed: %v", g)
	}
}

func TestMacACLIsBoundedAndRefusesNUL(t *testing.T) {
	for name, acl := range map[string]string{
		"too long": strings.Repeat("a", maxMacACL+1),
		"NUL":      "a\x00b",
	} {
		b, _ := json.Marshal(metaEntry{Path: "f", Kind: kindFile, ACL: strp(acl)})
		var e metaEntry
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		if checkMetaEntry(e) == nil {
			t.Errorf("%s was accepted", name)
		}
		// A backup never stores what a restore would refuse.
		r := &metaRecorder{}
		r.add(metaEntry{Path: "f", Kind: kindFile, ACL: strp(acl)})
		if r.entries[0].ACL != nil || r.droppedAttrs != 1 {
			t.Errorf("%s: recorder kept it (dropped=%d)", name, r.droppedAttrs)
		}
	}
	if err := checkMetaEntry(metaEntry{Path: "f", Kind: kindFile, ACL: strp(strings.Repeat("a", maxMacACL))}); err != nil {
		t.Errorf("a list at the limit was refused: %v", err)
	}
}

// An agent that does not know "ma" (v0.2.0) reads the same line and ignores it.
func TestOlderAgentIgnoresTheAccessListField(t *testing.T) {
	line := `{"p":"f","k":"f","m":420,"ma":"!#acl 1\n"}`
	var old struct {
		Path   string            `json:"p"`
		Kind   string            `json:"k"`
		Mode   *uint32           `json:"m"`
		Xattrs map[string][]byte `json:"x"`
	}
	if err := json.Unmarshal([]byte(line), &old); err != nil || old.Path != "f" || old.Xattrs != nil {
		t.Fatalf("%+v %v", old, err)
	}
}

// Mac access lists follow the Linux rule: key, root, owners, the same system,
// and no -ignore-acls.
func TestMacACLPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows restores only times")
	}
	mac := metaHeader{V: 1, OS: "darwin"}
	want := runtime.GOOS == "darwin" && isRoot()
	if p := newMetaPolicy(Config{}, true, mac); p.macACLs != want {
		t.Errorf("verified: %v, want %v", p.macACLs, want)
	}
	for name, p := range map[string]metaPolicy{
		"no key":             newMetaPolicy(Config{}, false, mac),
		"other system":       newMetaPolicy(Config{}, true, metaHeader{V: 1, OS: "linux"}),
		"-ignore-acls":       newMetaPolicy(Config{IgnoreACLs: true}, true, mac),
		"-ignore-ownership":  newMetaPolicy(Config{IgnoreOwnership: true}, true, mac),
		"a linux-only flag?": newMetaPolicy(Config{IgnoreXattrs: true, IgnoreACLs: true}, true, mac),
	} {
		if p.macACLs {
			t.Errorf("%s: access lists would be applied", name)
		}
	}
}

// AC5: a backup from the other kind of system (macOS on Linux or the reverse)
// restores its files, leaves its access lists off, counts them, and says so.
func TestAccessListsFromAnotherSystemAreLeftOffAndReported(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("Unix only")
	}
	b := metaBackup{files: map[string]string{"d/f": "x"}}
	mode := u32(0o640)
	if runtime.GOOS == "linux" {
		b.goos = "darwin"
		b.meta = []metaEntry{{Path: "d", Kind: kindDir, Mode: u32(0o755)},
			{Path: "d/f", Kind: kindFile, Mode: mode, ACL: strp("!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:read\n")}}
	} else {
		b.goos = "linux"
		b.meta = []metaEntry{{Path: "d", Kind: kindDir, Mode: u32(0o755)},
			{Path: "d/f", Kind: kindFile, Mode: mode, Xattrs: map[string][]byte{"system.posix_acl_access": posixACL(7, 7)}}}
	}
	cfg := newRestoreTest(t, b.server(t))
	var said []string
	dest := t.TempDir()
	res, err := Restore(cfg, "2026-01-01T00:00:00Z", dest, func(s string) { said = append(said, s) })
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 1 || res.WithheldAttrs != 1 {
		t.Fatalf("files=%d withheld=%d, want 1 and 1", res.Files, res.WithheldAttrs)
	}
	if !strings.Contains(strings.Join(said, "\n"), "left off") {
		t.Fatalf("the agent did not say what it left off: %q", said)
	}
	if runtime.GOOS == "darwin" {
		out, _ := exec.Command("ls", "-led", filepath.Join(dest, "d", "f")).CombinedOutput()
		if strings.Contains(string(out), "everyone") || strings.Contains(string(out), " 0:") {
			t.Fatalf("an access list was applied: %s", out)
		}
	}
}
