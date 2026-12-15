package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
)

// What a backup keeps of Windows files and folders besides their modified
// time: the attribute bits (read-only, hidden, system, archive, not content
// indexed), the creation time, and the owner, group and access list as a
// self-relative security descriptor. The audit list is never kept.

const (
	maxSDBytes = 64 << 10 // the largest descriptor a restore will apply

	faReadOnly   = 0x1
	faHidden     = 0x2
	faSystem     = 0x4
	faArchive    = 0x20
	faNoIndex    = 0x2000
	faNormal     = 0x80
	faKeptBits   = faReadOnly | faHidden | faSystem | faArchive | faNoIndex
	sdSelfRelBit = 0x8000
)

// maskFA keeps only the attribute bits a restore sets.
func maskFA(fa uint32) uint32 { return fa & faKeptBits }

// checkSD refuses a descriptor that is too large, is not in self-relative
// form, or points outside itself. On Windows the system's own validity check
// runs as well, before the descriptor is applied.
func checkSD(b []byte) error {
	if len(b) > maxSDBytes {
		return errors.New("security descriptor is too large")
	}
	if len(b) < 20 || b[0] != 1 {
		return errors.New("security descriptor is malformed")
	}
	if binary.LittleEndian.Uint16(b[2:])&sdSelfRelBit == 0 {
		return errors.New("security descriptor is not self-relative")
	}
	for i := 4; i < 20; i += 4 {
		off := binary.LittleEndian.Uint32(b[i:])
		if off != 0 && (off < 20 || off >= uint32(len(b))) {
			return errors.New("security descriptor points outside itself")
		}
	}
	return nil
}

// sdControl reads a descriptor's control bits.
func sdControl(b []byte) uint16 { return binary.LittleEndian.Uint16(b[2:]) }

const sdDACLProtected = 0x1000

// filterWinFields drops Windows fields where they do not belong: links never
// carry them, and on other systems folders do not either (only Windows puts
// a folder's back).
func (e *metaEntry) filterWinFields() {
	e.filterWinFieldsForOS(runtime.GOOS)
}

func (e *metaEntry) filterWinFieldsForOS(goos string) {
	if e.Kind == kindFile || (e.Kind == kindDir && goos == "windows") {
		return
	}
	e.SD, e.FA, e.CT = nil, nil, 0
}

func hasWinFields(e *metaEntry) bool {
	return e != nil && (e.Kind == kindFile || e.Kind == kindDir) && (e.FA != nil || e.CT != 0 || len(e.SD) > 0)
}

// winKept says the restore puts this entry's Windows fields back.
func winKept(e *metaEntry, pol metaPolicy) bool { return pol.winAttrs && hasWinFields(e) }

// newWinPolicy is what a Windows restore may put back. Attributes and creation
// times always come back (unless -ignore-permissions). Owners and access lists
// come back only from a backup verified with the key, run elevated, made on
// this same Windows machine, and with neither -ignore-acls nor
// -ignore-ownership; winWhy says what stopped them.
func newWinPolicy(cfg Config, verified bool, h metaHeader, elevated, sameMachine bool) metaPolicy {
	p := metaPolicy{winAttrs: !cfg.IgnorePermissions}
	switch {
	case cfg.IgnorePermissions:
		p.winWhy = "-ignore-permissions was given"
	case cfg.IgnoreOwnership || cfg.IgnoreACLs:
		p.winWhy = "-ignore-ownership or -ignore-acls was given"
	case !verified:
		p.winWhy = "the backup could not be verified (pass -keyfile with the datastore's recovery key)"
	case !elevated:
		p.winWhy = "this is not an administrator prompt (run the restore as administrator)"
	case h.OS != "windows":
		p.winWhy = "the backup was not made on Windows"
	case h.Machine == "" || !sameMachine:
		p.winWhy = "the backup was made on another machine, where those accounts mean something else; the files get the access of the folder they are restored into"
	default:
		p.winSD = true
	}
	return p
}

// winRestoreNotes tells what a restore left off, once, before it starts.
func winRestoreNotes(meta map[string]metaEntry, pol metaPolicy, logf func(string, ...interface{})) {
	if runtime.GOOS != "windows" || pol.winSD {
		return
	}
	var files, folders int
	for _, e := range meta {
		if len(e.SD) == 0 {
			continue
		}
		switch e.Kind {
		case kindFile:
			files++
		case kindDir:
			folders++
		}
	}
	winRestoreNotesCounts(files, folders, pol, logf)
}

func winRestoreNotesCounts(files, folders int, pol metaPolicy, logf func(string, ...interface{})) {
	if runtime.GOOS != "windows" || pol.winSD {
		return
	}
	if files > 0 {
		logf("owners and access lists are not restored for %d file(s): %s", files, pol.winWhy)
	}
	if folders > 0 {
		logf("owners and access lists are not restored for %d folder(s): %s", folders, pol.winWhy)
	}
}

// winSummary says what a Windows restore put back and left off.
func winSummary(res *RestoreResult, logf func(string, ...interface{})) {
	if res.WinAttrs == 0 && res.WinWithheld == 0 {
		return
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("%d item(s) got their attributes and creation times back", res.WinAttrs))
	if res.WinPerms > 0 {
		parts = append(parts, fmt.Sprintf("%d of them also got their owner and access list", res.WinPerms))
	}
	if res.WinWithheld > 0 {
		parts = append(parts, fmt.Sprintf("the owner and access list of %d item(s) were left off", res.WinWithheld))
	}
	logf("%s", strings.Join(parts, "; "))
}

// winNoRestoreRight is the policy when the account cannot get the right to
// set owners: attributes and times still come back, owners and access lists
// are left off and the reason says why.
func winNoRestoreRight(p metaPolicy, err error) metaPolicy {
	p.winSD = false
	p.winWhy = "this account cannot set owners (" + err.Error() + ")"
	return p
}

// winReplaces says a Windows file is built and renamed into place, because a
// saved owner and access list will be put on it.
func winReplaces(e *metaEntry, pol metaPolicy) bool {
	return winKept(e, pol) && pol.winSD && len(e.SD) > 0
}

// countWinWithheld counts a Windows item whose saved owner and access list, or
// attributes and creation time, are left off: by the policy, or because the
// restore is not on Windows.
func (r *RestoreResult) countWinWithheld(e *metaEntry, pol metaPolicy) {
	if !hasWinFields(e) {
		return
	}
	if len(e.SD) > 0 && !pol.winSD {
		if runtime.GOOS == "windows" {
			r.WinWithheld++
		}
		r.leftOff(LeftWinSecurity, e.Path)
	}
	if (e.FA != nil || e.CT != 0) && !pol.winAttrs {
		r.leftOff(LeftWinAttrs, e.Path)
	}
}
