package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// The list of backups the server knows it has (EBS-220).
//
// Garbage collection trusts the index files it can see. On a disk array a
// datastore's folders are spread over the member disks, so when one disk is
// absent the backups on it are simply not there, and their chunks on the other
// disks look unused. On 5 Dec 2026 a collection run with one of two disks
// absent removed 153 chunks of backups that were only out of sight.
//
// So the server keeps a list of the backups it published and did not remove.
// Before prune or garbage collection deletes anything, what is on disk is
// compared with the list. A backup that vanished without the server removing
// it, or a backup that names an index file the scan could not read, pauses
// cleanup until the disk is back or the owner says the backups are gone.

const inventoryFile = ".ebs-inventory.json"

var inventoryMu sync.Mutex

// The list file can itself be on the absent disk, so "this datastore has a
// list" is also recorded with the datastore's registration. internal/datastore
// imports this package, so main wires these two in.
var (
	InventoryStarted     = func(datastorePath string) bool { return false }
	MarkInventoryStarted = func(datastorePath string) error { return nil }
)

type inventory struct {
	// Snapshots holds "type/id/timestamp" for every published backup the
	// server has not removed.
	Snapshots []string `json:"snapshots"`
	// Accepted holds, per backup, the index files the owner has accepted as
	// lost. Such a backup stays listed and no longer pauses cleanup.
	Accepted map[string][]string `json:"accepted,omitempty"`
}

func (inv *inventory) has(key string) bool {
	for _, k := range inv.Snapshots {
		if k == key {
			return true
		}
	}
	return false
}

func (inv *inventory) accepted(key, file string) bool {
	for _, f := range inv.Accepted[key] {
		if f == file {
			return true
		}
	}
	return false
}

type inventoryState int

const (
	inventoryAbsent inventoryState = iota
	inventoryRead
	inventoryUnreadable
)

func loadInventoryLocked(datastorePath string) (*inventory, inventoryState) {
	data, err := os.ReadFile(filepath.Join(datastorePath, inventoryFile))
	if errors.Is(err, fs.ErrNotExist) {
		return &inventory{}, inventoryAbsent
	}
	if err != nil {
		return &inventory{}, inventoryUnreadable
	}
	var inv inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return &inventory{}, inventoryUnreadable
	}
	return &inv, inventoryRead
}

// saveInventoryLocked writes the list so that a power cut leaves either the
// old file or the new one, never an empty one.
func saveInventoryLocked(datastorePath string, inv *inventory) error {
	sort.Strings(inv.Snapshots)
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(datastorePath, inventoryFile)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if dir, err := os.Open(datastorePath); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

// snapshotKey names a backup folder as "type/id/timestamp".
func snapshotKey(datastorePath, snapDir string) (string, bool) {
	rel, err := filepath.Rel(datastorePath, snapDir)
	if err != nil {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	if strings.HasPrefix(rel, "../") || strings.Count(rel, "/") != 2 {
		return "", false
	}
	return rel, true
}

// NoteSnapshotPublished adds a backup that has just been published (an upload
// finished, a pull or a cloud import put it in place) to the list. When there
// is no list to add to, nothing is written: an upgraded datastore gets its
// list at its first collection, and a list that has gone missing must stay
// missing so that cleanup says so. A failure is logged, not returned: the
// backup is already in place, and the next collection that proceeds lists it.
func NoteSnapshotPublished(datastorePath, snapDir string) {
	// The counter also moves before a backup is written. Moving it again now
	// that the backup can be seen lets anything that keeps a listing by the
	// counter (the stale-backup watchdog) know its listing is out of date.
	MarkChanged(datastorePath)
	key, ok := snapshotKey(datastorePath, snapDir)
	if !ok {
		return
	}
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	inv, state := loadInventoryLocked(datastorePath)
	if state != inventoryRead || inv.has(key) {
		return
	}
	inv.Snapshots = append(inv.Snapshots, key)
	if err := saveInventoryLocked(datastorePath, inv); err != nil {
		log.Printf("[inventory] could not record %s: %v", key, err)
	}
}

// freshDatastore reports whether a datastore whose chunk store is about to
// be created holds nothing of any backup. Only then is it new: with a
// manifest or an index file here, the chunk folder is on a disk that is
// absent. An empty backup folder does not count: the upload that is setting
// the chunk store up has just made its own.
func freshDatastore(datastorePath string) bool {
	paths, failed := listSnapshotFolders(datastorePath)
	if len(failed) > 0 {
		return false
	}
	for _, snap := range paths {
		// Only a backup's own folder, named by its time. A pull's staging
		// folder holds index files before the backup exists.
		if _, err := time.Parse("2006-01-02T15:04:05Z", filepath.Base(snap)); err != nil {
			continue
		}
		entries, err := os.ReadDir(snap)
		if err != nil {
			return false
		}
		for _, e := range entries {
			if e.Name() == "index.json" || isIndexName(e.Name()) {
				return false
			}
		}
	}
	return true
}

// startInventory writes the empty list of a new datastore: it has no backups,
// so the list is complete from its first one. This is also how a fresh
// rotation disk, put in at a path whose other disks have lists, gets its own
// without anyone being asked.
func startInventory(datastorePath string) error {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	switch _, state := loadInventoryLocked(datastorePath); state {
	case inventoryRead:
		return nil
	case inventoryUnreadable:
		// Not replaced: it may list backups. Not ignored either: nothing
		// could be added to it.
		return errors.New("the datastore's list of backups is there but cannot be read")
	}
	return saveInventoryLocked(datastorePath, &inventory{Snapshots: []string{}})
}

// lastLook is the check made again immediately before the chunk index is
// rebuilt and the sweep begins, on a fresh listing: every backup that is here
// now, listed or not, must have had its index files read by this run's scan.
// One that came back since the scan, a folder that can no longer be listed or
// looked at, or a listed backup gone again, all stop the run with nothing
// deleted.
//
// finished names every published backup that is here at this last look. The
// run adds them to the list afterwards, which can only protect them: the list
// is read for "was this just published?" before a scan, never after this.
// That includes an upload that finished while the run was under way.
func lastLook(datastorePath string, scan *indexScan, activeDirs []string) (reasons []PauseReason, finished []string) {
	c := quickCheck(datastorePath)
	exact, _ := exactCheck(datastorePath, c, scan.read, activeDirs, scan.listedBefore)
	for _, snap := range c.paths {
		if key, ok := snapshotKey(datastorePath, snap); ok {
			if _, err := os.Stat(filepath.Join(snap, "index.json")); err == nil {
				finished = append(finished, key)
			}
		}
	}
	return append(c.reasons, exact...), finished
}

// hasChunkBuckets reports whether the chunk store holds, or ever held, a
// chunk. Buckets are made as chunks arrive, so a store with none is new. A
// chunk folder that cannot be listed is not known to be empty.
func hasChunkBuckets(datastorePath string) (bool, error) {
	d, err := os.Open(filepath.Join(datastorePath, ".chunks"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer d.Close()
	names, err := d.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return len(names) > 0, nil
}

// forgetSnapshots takes backups the server itself removed off the list.
func forgetSnapshots(datastorePath string, snapDirs ...string) error {
	if len(snapDirs) == 0 {
		return nil
	}
	gone := map[string]bool{}
	for _, d := range snapDirs {
		if key, ok := snapshotKey(datastorePath, d); ok {
			gone[key] = true
		}
	}
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	inv, state := loadInventoryLocked(datastorePath)
	if state != inventoryRead {
		return nil
	}
	kept := inv.Snapshots[:0]
	changed := false
	for _, k := range inv.Snapshots {
		if gone[k] {
			changed = true
			delete(inv.Accepted, k)
			continue
		}
		kept = append(kept, k)
	}
	if !changed {
		return nil
	}
	inv.Snapshots = kept
	return saveInventoryLocked(datastorePath, inv)
}

// listedSnapshots returns the keys on the list, for prune's abandoned-upload
// rule: a folder that was once a published backup is never an abandoned upload.
func listedSnapshots(datastorePath string) map[string]bool {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	inv, _ := loadInventoryLocked(datastorePath)
	m := make(map[string]bool, len(inv.Snapshots))
	for _, k := range inv.Snapshots {
		m[k] = true
	}
	return m
}

// listedIfReadable returns the keys on the list, or nil when there is no list
// that can be read: an absent list says nothing about which backups are new.
func listedIfReadable(datastorePath string) map[string]bool {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	inv, state := loadInventoryLocked(datastorePath)
	if state != inventoryRead {
		return nil
	}
	m := make(map[string]bool, len(inv.Snapshots))
	for _, k := range inv.Snapshots {
		m[k] = true
	}
	return m
}

// PauseReason is one thing that stops cleanup from deleting. ID is stable
// across passes (it names the backup or file, never a count); Text is for the
// owner.
type PauseReason struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// CollectionPaused is returned by prune and garbage collection when backups
// have gone that the server did not remove. Nothing was deleted.
type CollectionPaused struct {
	Reasons []PauseReason
}

func (p *CollectionPaused) Error() string {
	if len(p.Reasons) == 0 {
		return "cleanup is paused"
	}
	if len(p.Reasons) == 1 {
		return "cleanup is paused: " + p.Reasons[0].Text
	}
	return fmt.Sprintf("cleanup is paused: %s (and %d more)", p.Reasons[0].Text, len(p.Reasons)-1)
}

// Key identifies this set of reasons, so the page that showed a pause can say
// which one the owner accepted, and one pause is alerted once.
func (p *CollectionPaused) Key() string { return pauseKey(p.Reasons) }

func pauseKey(reasons []PauseReason) string {
	ids := make([]string, 0, len(reasons))
	for _, r := range reasons {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return hex.EncodeToString(sum[:8])
}

// Texts returns the reasons for display, at most max of them.
func (p *CollectionPaused) Texts(max int) []string {
	out := make([]string, 0, len(p.Reasons))
	for i, r := range p.Reasons {
		if i == max {
			out = append(out, fmt.Sprintf("and %d more", len(p.Reasons)-max))
			break
		}
		out = append(out, r.Text)
	}
	return out
}

// GCPause is the pause as kept in the state file for the datastore page.
type GCPause struct {
	Since   time.Time `json:"since"`
	Key     string    `json:"key"`
	Reasons []string  `json:"reasons"`
	// Alerted is set once the scheduler has sent the alert for this Key.
	Alerted bool `json:"alerted,omitempty"`
	// SnapshotsRemoved counts expired backups that retention removed, in the
	// passes that ended in this pause, before the pause was found. No chunk
	// was deleted, but which backups can be restored did change.
	SnapshotsRemoved int `json:"snapshots_removed,omitempty"`
}

// NotePausedRemovals adds to the recorded pause the backups a pass removed
// under retention before it paused.
func NotePausedRemovals(datastorePath string, n int) {
	if n <= 0 {
		return
	}
	if err := updateState(datastorePath, func(st *State) {
		if st.GCPaused != nil {
			st.GCPaused.SnapshotsRemoved += n
		}
	}); err != nil {
		log.Printf("[inventory] could not record what retention removed before the pause: %v", err)
	}
}

// Every reason is shown: the owner accepts the whole set, so they must be
// able to read the whole set. The cap only bounds a runaway list.
const pauseReasonsShown = 5000

const lostListText = "The server's list of this datastore's backups is missing or cannot be read. It may be on a disk that is absent. If you have just put in a disk that was last used with an older version, choose \"They are gone, carry on\"."

// listSnapshotFolders lists every backup folder of the datastore, and the
// folders it could not list for any reason but their not existing.
func listSnapshotFolders(datastorePath string) (paths []string, failed []string) {
	note := func(dir string, err error) {
		if !errors.Is(err, fs.ErrNotExist) {
			failed = append(failed, fmt.Sprintf("%s: %v", dir, err))
		}
	}
	for _, typeName := range []string{"vm", "ct", "host"} {
		typePath := filepath.Join(datastorePath, typeName)
		idEntries, err := os.ReadDir(typePath)
		if err != nil {
			note(typeName, err)
			continue
		}
		for _, idEntry := range idEntries {
			if !idEntry.IsDir() {
				continue
			}
			groupPath := filepath.Join(typePath, idEntry.Name())
			snapEntries, err := os.ReadDir(groupPath)
			if err != nil {
				note(typeName+"/"+idEntry.Name(), err)
				continue
			}
			for _, snapEntry := range snapEntries {
				if snapEntry.IsDir() {
					paths = append(paths, filepath.Join(groupPath, snapEntry.Name()))
				}
			}
		}
	}
	return paths, failed
}

// inventoryCheck is what one look at the datastore found.
type inventoryCheck struct {
	reasons []PauseReason
	paths   []string // every backup folder
	inv     *inventory
}

// quickCheck compares the list with the folders on disk. It reads no index
// file: one listing, the list, and a stat per listed backup.
func quickCheck(datastorePath string) inventoryCheck {
	var c inventoryCheck
	paths, failed := listSnapshotFolders(datastorePath)
	c.paths = paths
	for _, f := range failed {
		c.reasons = append(c.reasons, PauseReason{
			ID:   "list:" + f,
			Text: "A backup folder could not be listed (" + f + ")",
		})
	}
	inventoryMu.Lock()
	inv, state := loadInventoryLocked(datastorePath)
	inventoryMu.Unlock()
	c.inv = inv
	switch {
	case state == inventoryUnreadable:
		c.reasons = append(c.reasons, PauseReason{ID: "lost", Text: lostListText})
	case state == inventoryAbsent && InventoryStarted(datastorePath):
		// A datastore that had a list and has none now, yet holds backups or
		// chunks: the list is on a disk that is absent. What is visible
		// proves nothing about what is not.
		chunks, err := hasChunkBuckets(datastorePath)
		if err != nil {
			c.reasons = append(c.reasons, PauseReason{
				ID:   "list:.chunks",
				Text: fmt.Sprintf("The chunk folder could not be listed (%v)", err),
			})
		} else if len(paths) > 0 || chunks {
			c.reasons = append(c.reasons, PauseReason{ID: "lost", Text: lostListText})
		}
	}
	if state == inventoryRead && (len(inv.Snapshots) > 0 || anyFinished(paths)) {
		// There are backups, by the list or on disk, so there is a chunk
		// folder. One that is gone or cannot be listed is on a disk that is
		// absent, and prune must not go on removing backups meanwhile.
		if _, err := os.ReadDir(filepath.Join(datastorePath, ".chunks")); err != nil {
			c.reasons = append(c.reasons, PauseReason{
				ID:   "list:.chunks",
				Text: fmt.Sprintf("The chunk folder is missing or could not be listed (%v)", err),
			})
		}
	}
	for _, key := range inv.Snapshots {
		_, err := os.Stat(filepath.Join(datastorePath, filepath.FromSlash(key), "index.json"))
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist):
			c.reasons = append(c.reasons, PauseReason{
				ID:   "vanished:" + key,
				Text: "Backup " + displayKey(key) + " is no longer there",
			})
		default:
			c.reasons = append(c.reasons, PauseReason{
				ID:   "unreadable:" + key,
				Text: fmt.Sprintf("Backup %s cannot be looked at: %v", displayKey(key), err),
			})
		}
	}
	return c
}

// anyFinished reports whether any of the backup folders has a manifest.
func anyFinished(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(filepath.Join(p, "index.json")); err == nil {
			return true
		}
	}
	return false
}

func displayKey(key string) string {
	parts := strings.Split(key, "/")
	if len(parts) != 3 {
		return key
	}
	return parts[0] + "/" + parts[1] + " of " + parts[2]
}

// isIndexName reports whether name is an index file garbage collection reads.
func isIndexName(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".fidx") || strings.HasSuffix(name, ".didx")
}

// exactCheck holds every published backup against what the index scan read:
// each index file a backup's manifest names must be one the scan read. A file
// on an absent disk, or one that went missing while the scan ran, is not.
//
// A backup published while the scan ran may have index files the scan passed
// before they were there. It is known by the list: on it now, not on it
// before the scan (listedBefore). For such a backup a file that is on disk is
// enough. listedBefore is nil when the list could not be read before the
// scan: then nothing is known to be new, and nothing is excused. Any other backup with an index file on disk that the scan did not
// read came back while the scan ran: the run stops, and the next one reads it.
func exactCheck(datastorePath string, c inventoryCheck, read map[string]struct{}, activeDirs []string, listedBefore map[string]bool) (reasons []PauseReason, verified []string) {
	active := map[string]bool{}
	for _, d := range activeDirs {
		active[filepath.Clean(d)] = true
	}
	listedNow := make(map[string]bool, len(c.inv.Snapshots))
	for _, k := range c.inv.Snapshots {
		listedNow[k] = true
	}
	for _, snap := range c.paths {
		if active[filepath.Clean(snap)] {
			continue
		}
		key, ok := snapshotKey(datastorePath, snap)
		if !ok {
			continue
		}
		publishedDuringScan := listedBefore != nil && listedNow[key] && !listedBefore[key]
		f, err := os.Open(filepath.Join(snap, "index.json"))
		if errors.Is(err, fs.ErrNotExist) {
			// An upload not yet finished, or a vanished backup quickCheck names.
			continue
		}
		if err != nil {
			reasons = append(reasons, PauseReason{
				ID:   "unreadable:" + key,
				Text: fmt.Sprintf("Backup %s: its index.json cannot be read: %v", displayKey(key), err),
			})
			continue
		}
		complete := true
		var missingFiles []string
		var unreadFiles []string
		m, _, perr := chunkfmt.StreamManifestReader(f, func(mf chunkfmt.ManifestFile) error {
			if !isIndexName(mf.Filename) {
				return nil
			}
			if _, ok := read[filepath.Join(snap, mf.Filename)]; ok {
				return nil
			}
			// On disk now and not read by the scan: it arrived, or came back,
			// while the scan ran. That holds for a file the owner had accepted
			// as lost too: it is here again, and its chunks are in use.
			if fi, serr := os.Stat(filepath.Join(snap, mf.Filename)); serr == nil && fi.Mode().IsRegular() {
				if publishedDuringScan {
					return nil
				}
				complete = false
				unreadFiles = append(unreadFiles, mf.Filename)
				return nil
			}
			if c.inv.accepted(key, mf.Filename) {
				return nil
			}
			complete = false
			missingFiles = append(missingFiles, mf.Filename)
			return nil
		})
		f.Close()
		if perr != nil {
			if c.inv.accepted(key, "index.json") {
				continue
			}
			reasons = append(reasons, PauseReason{
				ID:   "manifest:" + key,
				Text: "Backup " + displayKey(key) + ": its index.json is damaged",
			})
			continue
		}
		for _, fn := range unreadFiles {
			reasons = append(reasons, PauseReason{
				ID:   "unread:" + key + "/" + fn,
				Text: "Backup " + displayKey(key) + " came back while it was being read; the next cleanup reads it",
			})
		}
		for _, fn := range missingFiles {
			text := "Backup " + displayKey(key) + " is missing its index file " + fn
			if chunkfmt.IsSealedPathFormat(m.PathFormat) {
				text = "Backup " + displayKey(key) + " (sealed) is missing its piece list"
			}
			reasons = append(reasons, PauseReason{
				ID:   "missing:" + key + "/" + fn,
				Text: text,
			})
		}
		if complete {
			// Everything this backup names was read, or is accounted for.
			verified = append(verified, key)
		}
	}
	return reasons, verified
}

// recordPause keeps the pause for the datastore page and returns the error
// every caller hands on. The time and the alert mark of a pause that has not
// changed are kept.
func recordPause(datastorePath string, reasons []PauseReason) *CollectionPaused {
	p := &CollectionPaused{Reasons: reasons}
	key := p.Key()
	// A scheduled pass must not be skipped as "nothing changed" while this
	// stands: it is the pass that alerts, and the one that carries on when
	// the disk is back.
	clearClean(datastorePath)
	if err := updateState(datastorePath, func(st *State) {
		if st.GCPaused != nil && st.GCPaused.Key == key {
			return
		}
		removed := 0
		if st.GCPaused != nil {
			removed = st.GCPaused.SnapshotsRemoved
		}
		st.GCPaused = &GCPause{Since: time.Now().UTC(), Key: key, Reasons: p.Texts(pauseReasonsShown), SnapshotsRemoved: removed}
	}); err != nil {
		log.Printf("[inventory] could not record the pause: %v", err)
	}
	log.Printf("[inventory] cleanup paused, nothing deleted: %s", p.Error())
	return p
}

func clearPause(datastorePath string) {
	st, err := LoadState(datastorePath)
	if err != nil || st.GCPaused == nil {
		return
	}
	if err := updateState(datastorePath, func(st *State) { st.GCPaused = nil }); err != nil {
		log.Printf("[inventory] could not clear the pause: %v", err)
	}
}

// PauseToAlert returns the recorded pause when no alert has gone out for it.
// The caller sends the alert and then calls PauseAlerted, so an alert that
// could not be delivered is tried again at the next pass.
func PauseToAlert(datastorePath string) (GCPause, bool) {
	st, err := LoadState(datastorePath)
	if err != nil || st.GCPaused == nil || st.GCPaused.Alerted {
		return GCPause{}, false
	}
	return *st.GCPaused, true
}

// PauseAlerted records that the alert for the pause with this key went out.
func PauseAlerted(datastorePath, key string) {
	if err := updateState(datastorePath, func(st *State) {
		if st.GCPaused != nil && st.GCPaused.Key == key {
			st.GCPaused.Alerted = true
		}
	}); err != nil {
		log.Printf("[inventory] could not record that the pause was alerted: %v", err)
	}
}

// CheckBeforeCleanup is run by anything about to prune. It reads the index
// files as a collection would and returns *CollectionPaused when backups have
// vanished or are missing index files, before anything is removed: prune must
// not take a backup, or the folder of one, that this would have named.
func CheckBeforeCleanup(datastorePath string, active ActiveSessions) error {
	if reasons, _, _ := fullCheck(datastorePath, activeSnapDirs(active)); len(reasons) > 0 {
		return recordPause(datastorePath, reasons)
	}
	return nil
}

func activeSnapDirs(active ActiveSessions) []string {
	if active == nil {
		return nil
	}
	return active.ActiveSnapDirs()
}

// fullCheck reads every index file and holds the backups against the list
// and against what was read. An index scan that fails is itself a reason: a
// folder that cannot be read may hold what a backup needs.
func fullCheck(datastorePath string, activeDirs []string) (reasons []PauseReason, c inventoryCheck, scan *indexScan) {
	listedBefore := listedIfReadable(datastorePath)
	referenced, read, err := collectReferencedDigests(datastorePath)
	if afterIndexScan != nil {
		afterIndexScan()
	}
	// An index file the owner had accepted as lost and that has been read
	// again is no longer lost, whatever else is wrong, even a scan that then
	// failed: if it goes again, that is a new loss to ask about. If that
	// cannot be written down, nothing is deleted on the strength of it.
	rerr := retireAccepted(datastorePath, read)
	c = quickCheck(datastorePath)
	if rerr != nil {
		c.reasons = append(c.reasons, PauseReason{ID: "list:inventory", Text: "The list of backups could not be updated: " + rerr.Error()})
	}
	if err != nil {
		return append(c.reasons, PauseReason{ID: "scan", Text: "The backups' index files could not all be read: " + err.Error()}), c, nil
	}
	exact, _ := exactCheck(datastorePath, c, read, activeDirs, listedBefore)
	return append(c.reasons, exact...), c, &indexScan{referenced: referenced, read: read, listedBefore: listedBefore}
}

// indexScan is what one read of the datastore's index files found.
type indexScan struct {
	referenced map[string]struct{}
	read       map[string]struct{}
	// listedBefore is the list as it stood before the scan began.
	listedBefore map[string]bool
}

// retireAccepted takes off the accepted list every index file that this
// scan read, and every accepted damaged manifest that parses again.
func retireAccepted(datastorePath string, read map[string]struct{}) error {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	inv, state := loadInventoryLocked(datastorePath)
	if state != inventoryRead || len(inv.Accepted) == 0 {
		return nil
	}
	changed := false
	for key, files := range inv.Accepted {
		kept := files[:0]
		for _, f := range files {
			back := false
			if f == "index.json" {
				if _, _, perr := chunkfmt.StreamManifest(filepath.Join(datastorePath, filepath.FromSlash(key)), nil); perr == nil {
					back = true
				}
			} else {
				_, back = read[filepath.Join(datastorePath, filepath.FromSlash(key), f)]
			}
			if !back {
				kept = append(kept, f)
			}
		}
		if len(kept) != len(files) {
			changed = true
		}
		if len(kept) == 0 {
			delete(inv.Accepted, key)
		} else {
			inv.Accepted[key] = kept
		}
	}
	if changed {
		return saveInventoryLocked(datastorePath, inv)
	}
	return nil
}

// noteCollectionProceeds brings the list up to date when a collection has
// found nothing wrong: every published backup seen at its last look is
// listed. A list that has gone since that look, on a datastore that had one,
// stops the run: it is not started again from what happens to be visible.
func noteCollectionProceeds(datastorePath string, verified []string) error {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	inv, state := loadInventoryLocked(datastorePath)
	if state == inventoryUnreadable {
		return errListGone
	}
	if state == inventoryAbsent && InventoryStarted(datastorePath) {
		// It was there at the last look, or the datastore was empty. Only an
		// empty datastore may start again: anything else here means the list
		// went a moment ago, and what is visible proves nothing.
		chunks, err := hasChunkBuckets(datastorePath)
		paths, failed := listSnapshotFolders(datastorePath)
		if err != nil || chunks || len(paths) > 0 || len(failed) > 0 || len(verified) > 0 {
			return errListGone
		}
	}
	if state == inventoryAbsent {
		// The first list of an upgraded datastore. An upload that finished a
		// moment ago had no list to add itself to, so the folders are listed
		// once more here, under the list's lock.
		paths, failed := listSnapshotFolders(datastorePath)
		if len(failed) > 0 {
			return &listFailed{failed}
		}
		for _, snap := range paths {
			if key, ok := snapshotKey(datastorePath, snap); ok {
				if _, err := os.Stat(filepath.Join(snap, "index.json")); err == nil {
					verified = append(verified, key)
				}
			}
		}
	}

	have := map[string]bool{}
	for _, k := range inv.Snapshots {
		have[k] = true
	}
	changed := state == inventoryAbsent
	for _, key := range verified {
		if !have[key] {
			inv.Snapshots = append(inv.Snapshots, key)
			have[key] = true
			changed = true
		}
	}
	if changed {
		if err := saveInventoryLocked(datastorePath, inv); err != nil {
			return fmt.Errorf("write the list of backups: %w", err)
		}
	}
	if !InventoryStarted(datastorePath) {
		if err := MarkInventoryStarted(datastorePath); err != nil {
			return fmt.Errorf("record that the datastore has a list of backups: %w", err)
		}
	}
	return nil
}

// NoteExistingInventory puts on record that a datastore has a list when its
// list file can be read and the record says otherwise: the record was written
// by a server older than the list (a downgrade and return), which drops it.
func NoteExistingInventory(datastorePath string) {
	if InventoryStarted(datastorePath) {
		return
	}
	inventoryMu.Lock()
	_, state := loadInventoryLocked(datastorePath)
	inventoryMu.Unlock()
	if state != inventoryRead {
		return
	}
	if err := MarkInventoryStarted(datastorePath); err != nil {
		log.Printf("[inventory] could not record that the datastore has a list of backups: %v", err)
	}
}

// listFailed is returned when the first list could not be made because a
// backup folder could not be listed: the caller records it as a pause.
type listFailed struct{ folders []string }

func (e *listFailed) Error() string {
	return "a backup folder could not be listed: " + strings.Join(e.folders, "; ")
}

// errListGone is returned when the list was there at the last look and is not
// now: the caller records it as the lost-list pause.
var errListGone = errors.New("the list of backups cannot be read")

// ErrPauseChanged is returned by AcceptVanished when what is wrong now is not
// what the owner was shown.
var ErrPauseChanged = errors.New("what is missing has changed since the page was loaded")

// ErrCannotAccept is returned when the pause is one the owner cannot wave
// through: a folder that could not be listed is not known to be gone.
var ErrCannotAccept = errors.New("a folder could not be listed, so nothing is known to be gone")

// AcceptVanished is the owner saying "they are gone, carry on" to the pause
// identified by key. Exactly what that pause named comes off the list: the
// vanished backups, and the lost index files as accepted. Anything else that
// has gone since is a new pause. It deletes nothing: the next cleanup does.
// The caller holds the store lock.
func AcceptVanished(datastorePath, key string, active ActiveSessions) error {
	reasons, _, _ := fullCheck(datastorePath, activeSnapDirs(active))
	if len(reasons) == 0 {
		clearPause(datastorePath)
		return nil
	}
	lost := false
	for _, r := range reasons {
		if r.ID == "scan" || strings.HasPrefix(r.ID, "list:") || strings.HasPrefix(r.ID, "unreadable:") || strings.HasPrefix(r.ID, "unread:") {
			recordPause(datastorePath, reasons)
			return ErrCannotAccept
		}
		lost = lost || r.ID == "lost"
	}
	if pauseKey(reasons) != key {
		recordPause(datastorePath, reasons)
		return ErrPauseChanged
	}

	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	inv, state := loadInventoryLocked(datastorePath)
	if state != inventoryRead {
		// The list is gone and the owner has accepted that: it starts again
		// from the backups that are here.
		// Listed again here, under the list's lock: an upload that finished
		// since the check could not add itself to a list that was not there.
		inv = &inventory{}
		paths, failed := listSnapshotFolders(datastorePath)
		if len(failed) > 0 {
			return ErrCannotAccept
		}
		for _, snap := range paths {
			if k, ok := snapshotKey(datastorePath, snap); ok {
				if _, err := os.Stat(filepath.Join(snap, "index.json")); err == nil {
					inv.Snapshots = append(inv.Snapshots, k)
				}
			}
		}
	} else if lost {
		return ErrPauseChanged
	}
	if state != inventoryRead && !lost {
		// The list went between the check and now. Starting it again was not
		// what the owner was shown.
		return ErrPauseChanged
	}
	if inv.Accepted == nil {
		inv.Accepted = map[string][]string{}
	}
	gone := map[string]bool{}
	for _, r := range reasons {
		if k, ok := strings.CutPrefix(r.ID, "vanished:"); ok {
			gone[k] = true
			continue
		}
		if k, ok := strings.CutPrefix(r.ID, "manifest:"); ok {
			// A damaged index.json names nothing. The index files still in the
			// folder go on being read, so their chunks are kept.
			inv.Accepted[k] = append(inv.Accepted[k], "index.json")
			continue
		}
		if rest, ok := strings.CutPrefix(r.ID, "missing:"); ok {
			// "type/id/timestamp/file": the key is the first three parts.
			if parts := strings.SplitN(rest, "/", 4); len(parts) == 4 {
				k := strings.Join(parts[:3], "/")
				inv.Accepted[k] = append(inv.Accepted[k], parts[3])
			}
		}
	}
	kept := inv.Snapshots[:0]
	for _, k := range inv.Snapshots {
		if gone[k] {
			delete(inv.Accepted, k)
			continue
		}
		kept = append(kept, k)
	}
	inv.Snapshots = kept
	if err := saveInventoryLocked(datastorePath, inv); err != nil {
		return fmt.Errorf("write the list of backups: %w", err)
	}
	if !InventoryStarted(datastorePath) {
		if err := MarkInventoryStarted(datastorePath); err != nil {
			return fmt.Errorf("record that the datastore has a list of backups: %w", err)
		}
	}
	if err := updateState(datastorePath, func(st *State) { st.GCPaused = nil }); err != nil {
		return fmt.Errorf("clear the pause: %w", err)
	}
	MarkChanged(datastorePath)
	return nil
}
