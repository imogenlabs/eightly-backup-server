package agent

import "sort"

// What a restore can leave off, by kind. A restore that leaves any of these
// off has not brought the files back exactly as they were, and says so.
const (
	LeftOwners      = "owners"                          // the saved owner or group, where the file ended up with another
	LeftPermissions = "permissions"                     // permission bits, setuid and setgid included
	LeftAccessLists = "access_lists"                    // Linux and macOS access lists
	LeftWinSecurity = "windows_owners_and_access_lists" // a Windows item's saved owner, group and access list
	LeftWinAttrs    = "windows_attributes"              // a Windows item's attributes and creation time
	LeftAttributes  = "extended_attributes"             // other extended attributes and file capabilities
	LeftHardLinks   = "hard_links_as_copies"            // names restored as separate files instead of links
	LeftSymlinks    = "symbolic_links"                  // symbolic links skipped (Windows)
	LeftReadOnly    = "read_only"                       // read-only that could not be put back after a failed replacement
)

// MaxLeftOffPaths is how many paths a restore lists for each kind; the count
// is always exact.
const MaxLeftOffPaths = 100

// leftOff records one item left off, of the given kind.
func (r *RestoreResult) leftOff(kind, path string) {
	if r.LeftOff == nil {
		r.LeftOff = map[string]int{}
		r.LeftOffPaths = map[string][]string{}
	}
	r.LeftOff[kind]++
	if path != "" && len(r.LeftOffPaths[kind]) < MaxLeftOffPaths {
		r.LeftOffPaths[kind] = append(r.LeftOffPaths[kind], path)
	}
}

// LeftOffTotal is how many items the restore left something off.
func (r *RestoreResult) LeftOffTotal() int {
	n := 0
	for _, c := range r.LeftOff {
		n += c
	}
	return n
}

// LeftOffKinds lists the kinds left off, in a fixed order.
func (r *RestoreResult) LeftOffKinds() []string {
	kinds := make([]string, 0, len(r.LeftOff))
	for k, c := range r.LeftOff {
		if c > 0 {
			kinds = append(kinds, k)
		}
	}
	sort.Strings(kinds)
	return kinds
}
