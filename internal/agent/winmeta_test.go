package agent

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// A minimal self-relative descriptor: revision 1, self-relative control bit,
// no owner, group or lists.
func tinySD(control uint16) []byte {
	b := make([]byte, 20)
	b[0] = 1
	binary.LittleEndian.PutUint16(b[2:], control)
	return b
}

func TestCheckSDRefusesWhatIsNotAPlainSelfRelativeDescriptor(t *testing.T) {
	if err := checkSD(tinySD(sdSelfRelBit)); err != nil {
		t.Fatalf("a good descriptor refused: %v", err)
	}
	if checkSD(tinySD(0)) == nil {
		t.Error("a descriptor that is not self-relative was accepted")
	}
	if checkSD(make([]byte, 10)) == nil {
		t.Error("a short descriptor was accepted")
	}
	big := tinySD(sdSelfRelBit)
	big = append(big, make([]byte, maxSDBytes)...)
	if checkSD(big) == nil {
		t.Error("a descriptor over 64 KiB was accepted")
	}
	out := tinySD(sdSelfRelBit)
	binary.LittleEndian.PutUint32(out[4:], 9999) // owner points past the end
	if checkSD(out) == nil {
		t.Error("a descriptor pointing outside itself was accepted")
	}
}

func TestMaskFAKeepsOnlyTheFiveBits(t *testing.T) {
	all := uint32(0xFFFFFFFF)
	if got := maskFA(all); got != faReadOnly|faHidden|faSystem|faArchive|faNoIndex {
		t.Fatalf("mask %#x", got)
	}
	if maskFA(0x10|0x800|0x4000) != 0 { // directory, compressed, encrypted
		t.Error("bits that a restore must not set were kept")
	}
}

// The restore policy table: what comes back in each situation.
func TestWindowsPolicyTable(t *testing.T) {
	win := metaHeader{OS: "windows", Machine: "S-1-5-21-1-2-3"}
	cases := []struct {
		name        string
		cfg         Config
		verified    bool
		h           metaHeader
		elevated    bool
		same        bool
		attrs, sd   bool
		whyContains string
	}{
		{"everything", Config{}, true, win, true, true, true, true, ""},
		{"no key", Config{}, false, win, true, true, true, false, "-keyfile"},
		{"not elevated", Config{}, true, win, false, true, true, false, "administrator"},
		{"other machine", Config{}, true, win, true, false, true, false, "another machine"},
		{"no machine recorded", Config{}, true, metaHeader{OS: "windows"}, true, true, true, false, "another machine"},
		{"made on linux", Config{}, true, metaHeader{OS: "linux"}, true, true, true, false, "not made on Windows"},
		{"ignore acls", Config{IgnoreACLs: true}, true, win, true, true, true, false, "-ignore"},
		{"ignore ownership", Config{IgnoreOwnership: true}, true, win, true, true, true, false, "-ignore"},
		{"ignore permissions", Config{IgnorePermissions: true}, true, win, true, true, false, false, "-ignore-permissions"},
	}
	for _, c := range cases {
		p := newWinPolicy(c.cfg, c.verified, c.h, c.elevated, c.same)
		if p.winAttrs != c.attrs || p.winSD != c.sd {
			t.Errorf("%s: attrs=%v sd=%v, want %v %v", c.name, p.winAttrs, p.winSD, c.attrs, c.sd)
		}
		if c.whyContains != "" && !strings.Contains(p.winWhy, c.whyContains) {
			t.Errorf("%s: reason %q lacks %q", c.name, p.winWhy, c.whyContains)
		}
		if c.sd && p.winWhy != "" {
			t.Errorf("%s: applied but gave a reason", c.name)
		}
	}
}

// AC8 (the identity check): a backup from another machine, or one that does
// not say which machine, never gets its descriptors applied.
func TestAnotherMachineNeverGetsItsDescriptorsApplied(t *testing.T) {
	h := metaHeader{OS: "windows", Machine: "S-1-5-21-1-2-3"}
	if newWinPolicy(Config{}, true, h, true, h.Machine == "S-1-5-21-9-9-9").winSD {
		t.Fatal("applied on a machine with another identity")
	}
	if !newWinPolicy(Config{}, true, h, true, h.Machine == "S-1-5-21-1-2-3").winSD {
		t.Fatal("not applied on the same machine")
	}
}

// Links never carry Windows fields. Folders keep them on Windows (EBS-233:
// they are put back there) and drop them on other systems; files keep them.
// This replaces the files-only rule the test held before folders were kept.
func TestWindowsFieldsOnFoldersAndLinks(t *testing.T) {
	fa := uint32(faHidden)
	sd := tinySD(sdSelfRelBit)
	folderKeeps := runtime.GOOS == "windows"
	rec := &metaRecorder{}
	rec.add(metaEntry{Path: "d", Kind: kindDir, SD: sd, FA: &fa, CT: 5})
	rec.add(metaEntry{Path: "f", Kind: kindFile, SD: sd, FA: &fa, CT: 5})
	for _, e := range rec.entries {
		kept := e.SD != nil && e.FA != nil && e.CT != 0
		if e.Kind == kindDir && kept != folderKeeps {
			t.Fatalf("the recorder kept Windows fields on a folder: %v, want %v: %+v", kept, folderKeeps, e)
		}
		if e.Kind == kindFile && !kept {
			t.Fatalf("the recorder lost Windows fields on a file: %+v", e)
		}
	}
	// Read back from a backup: a link's are always ignored, a folder's only
	// off Windows.
	raw := []metaEntry{{Path: "d", Kind: kindDir, SD: sd, FA: &fa, CT: 5}, {Path: "d/l", Kind: kindLink, Target: "x", SD: sd, FA: &fa, CT: 5}, {Path: "d/f", Kind: kindFile, SD: sd}}
	parts, err := encodeMetaWith(metaHeader{OS: "windows", Machine: "m"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	h, got, err := decodeMeta(strings.NewReader(string(parts[0])))
	if err != nil {
		t.Fatal(err)
	}
	if h.Machine != "m" {
		t.Errorf("machine identity lost: %+v", h)
	}
	if e := got["d/l"]; e.SD != nil || e.FA != nil || e.CT != 0 {
		t.Errorf("a link kept Windows fields on restore: %+v", e)
	}
	if e := got["d"]; (e.SD != nil && e.FA != nil && e.CT != 0) != folderKeeps {
		t.Errorf("folder Windows fields on restore: %+v, want kept=%v", e, folderKeeps)
	}
	if len(got["d/f"].SD) == 0 {
		t.Error("a file lost its descriptor")
	}
}

// A descriptor that is not valid is refused when the backup is read.
func TestRestoreRefusesABadDescriptor(t *testing.T) {
	parts, err := encodeMetaWith(metaHeader{OS: "windows"}, []metaEntry{{Path: "f", Kind: kindFile, SD: tinySD(0)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeMeta(strings.NewReader(string(parts[0]))); err == nil {
		t.Fatal("a descriptor that is not self-relative was read")
	}
}

// AC4/AC5: an agent that does not know the new fields reads the same line and
// ignores them; and a line from an older agent decodes with the fields empty.
func TestWindowsFieldsAreInvisibleToOlderReaders(t *testing.T) {
	fa := uint32(faHidden | faReadOnly)
	line, err := json.Marshal(metaEntry{Path: "f", Kind: kindFile, MTime: 7, SD: tinySD(sdSelfRelBit), FA: &fa, CT: 9}.toWire())
	if err != nil {
		t.Fatal(err)
	}
	var old struct { // the v0.2.0 entry
		Path  string `json:"p"`
		Kind  string `json:"k"`
		MTime int64  `json:"t"`
	}
	if err := json.Unmarshal(line, &old); err != nil || old.Path != "f" || old.Kind != kindFile || old.MTime != 7 {
		t.Fatalf("older reader: %+v %v", old, err)
	}
	var cur metaEntry
	if err := json.Unmarshal([]byte(`{"p":"f","k":"f","t":7}`), &cur); err != nil || cur.SD != nil || cur.FA != nil || cur.CT != 0 || hasWinFields(&cur) {
		t.Fatalf("an old line decoded with Windows fields: %+v %v", cur, err)
	}
	if winKept(&cur, metaPolicy{winAttrs: true}) {
		t.Fatal("an old entry counts as having Windows fields")
	}
}

// An account that cannot get the right to set owners still restores
// attributes and times, and says why the rest was left off.
func TestAnAccountWithoutTheRestoreRightLeavesOffOwners(t *testing.T) {
	win := metaHeader{OS: "windows", Machine: "m"}
	p := newWinPolicy(Config{}, true, win, true, true)
	if !p.winSD {
		t.Fatal("setup: expected owners to be applied")
	}
	p = winNoRestoreRight(p, errors.New("no right"))
	if p.winSD || !p.winAttrs || !strings.Contains(p.winWhy, "no right") {
		t.Fatalf("policy %+v", p)
	}
}
