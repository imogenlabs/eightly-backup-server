package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// RunCleanup prunes every group by the retention its box last sent, then runs
// garbage collection, whether or not anything was pruned.
//
// Until EOS-2704 the only thing that asked for garbage collection was a box,
// and only after its own prune removed something. A refused delete, a failed
// upload on a full disk or a box that was switched off each meant no collection,
// which meant no space came back, which meant the next upload failed too.
//
// A group that never sent a retention is never touched: with no policy the
// server has no way to know what is expired. GC keeps every chunk that any
// remaining index references and every chunk an active session may still need
// (see RunGCSafe).
func RunCleanup(datastorePath string, active ActiveSessions) (*CleanupReport, error) {
	rep := &CleanupReport{StartedAt: time.Now().UTC()}

	policies, err := LoadRetentions(datastorePath)
	if err != nil {
		// Without the policies nothing is known to be expired, so nothing is
		// pruned; collection of already-orphaned chunks is still safe.
		rep.Errors = append(rep.Errors, "could not read the remembered retentions, so nothing was pruned: "+err.Error())
		policies = nil
	}
	return pruneAndCollect(datastorePath, policies, active, rep, nil)
}

// RunCleanupWithPolicy is RunCleanup for a scheduled prune-and-GC job: the
// job's retention applies to every listed group ("type/id"), and the result is
// recorded as the datastore's last cleanup, the same as the built-in pass, so
// the datastore page shows what the job pruned and freed.
func RunCleanupWithPolicy(datastorePath, job string, groups []string, policy RetentionPolicy, active ActiveSessions, progress func(cur, total int, stage string)) (*CleanupReport, error) {
	rep := &CleanupReport{StartedAt: time.Now().UTC(), Job: job}
	policies := make(map[string]RetentionPolicy, len(groups))
	for _, g := range groups {
		policies[g] = policy
	}
	return pruneAndCollect(datastorePath, policies, active, rep, progress)
}

// pruneAndCollect prunes each group by its policy, collects garbage, reconciles
// the chunk index and records the report as the last cleanup.
func pruneAndCollect(datastorePath string, policies map[string]RetentionPolicy, active ActiveSessions, rep *CleanupReport, progress func(cur, total int, stage string)) (*CleanupReport, error) {
	// Only the built-in pass may find the datastore clean: a job prunes its
	// own groups by its own policy, which says nothing about the retentions
	// the boxes sent. The counter is read before any work, so a change made
	// while the pass runs is never taken for one it has dealt with.
	builtin := rep.Job == ""
	gen := ChangeGeneration(datastorePath)
	settled := !uploading(datastorePath, active)

	// Nothing is pruned or collected while backups are missing that the server
	// did not remove (EBS-220). The pass is not settled, so the next one looks
	// again; when the disk is back it carries on by itself.
	paused := func(p *CollectionPaused) (*CleanupReport, error) {
		rep.Paused = p.Texts(pauseReasonsShown)
		NotePausedRemovals(datastorePath, rep.SnapshotsRemoved)
		if builtin {
			clearClean(datastorePath)
		}
		rep.FinishedAt = time.Now().UTC()
		if serr := updateState(datastorePath, func(st *State) { st.LastCleanup = rep }); serr != nil {
			log.Printf("[cleanup] could not record the paused pass: %v", serr)
		}
		return rep, nil
	}
	if err := CheckBeforeCleanup(datastorePath, active); err != nil {
		var p *CollectionPaused
		if errors.As(err, &p) {
			return paused(p)
		}
	}

	groups := make([]string, 0, len(policies))
	for g := range policies {
		groups = append(groups, g)
	}
	sort.Strings(groups)

	for _, g := range groups {
		backupType, backupID, ok := strings.Cut(g, "/")
		if !ok {
			continue
		}
		prune := pruneAndMark
		if builtin {
			prune = pruneGroup
		}
		res, perr := prune(datastorePath, backupType, backupID, policies[g], false, active)
		if res != nil {
			if res.YoungUnfinished > 0 {
				settled = false
			}
			rep.SnapshotsRemoved += res.Removed
			if res.Removed > 0 {
				rep.GroupsPruned++
			}
		}
		// A group whose folder is gone has nothing to prune; its remembered
		// retention must not turn every cleanup into a failure.
		// What an earlier prune left half-deleted is still an error.
		switch {
		case perr == nil:
		case !errors.Is(perr, fs.ErrNotExist):
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", g, perr))
		case res != nil:
			for _, pe := range res.Errors {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %s", pe.Snapshot, pe.Reason))
			}
		}
	}

	gc, gerr := RunGCSafe(datastorePath, active, progress)
	var gcPaused *CollectionPaused
	if errors.As(gerr, &gcPaused) {
		return paused(gcPaused)
	}
	if gerr != nil {
		rep.Errors = append(rep.Errors, "garbage collection failed: "+gerr.Error())
	} else {
		rep.GC = gc
		if !builtin && gc.ChunksRemoved > 0 {
			// A job's sweep is not the built-in pass's own work.
			MarkChanged(datastorePath)
		}
		if gc.SkippedInflight > 0 || gc.DeleteFailures > 0 || gc.IndexFailures > 0 {
			settled = false
		}
	}

	// After collection, so a chunk just swept is not recorded again.
	added, rerr := ReconcileChunkIndex(datastorePath)
	rep.IndexRowsAdded = added
	if rerr != nil {
		rep.Errors = append(rep.Errors, "chunk index reconcile failed: "+rerr.Error())
	}
	rep.FinishedAt = time.Now().UTC()

	if serr := updateState(datastorePath, func(st *State) {
		st.LastCleanup = rep
		if rep.Job == "" {
			at := rep.FinishedAt
			st.LastBuiltinCleanup = &at
		}
	}); serr != nil {
		log.Printf("[cleanup] could not record the report: %v", serr)
	}
	if builtin {
		// Clean means another pass would find nothing to do: no error, nothing
		// held back for an upload, no leftover still too young to remove.
		// A chunk the index had no row for was invisible to this pass's
		// sweep; the next pass can collect it, so this one is not the last word.
		if settled && added == 0 && len(rep.Errors) == 0 {
			markClean(datastorePath, gen)
		} else {
			clearClean(datastorePath)
		}
	}
	if gerr != nil {
		return rep, gerr
	}
	return rep, nil
}

// uploading reports whether an upload to this datastore is in progress.
func uploading(datastorePath string, active ActiveSessions) bool {
	if active == nil {
		return false
	}
	root := changeKey(datastorePath) + string(filepath.Separator)
	for _, d := range active.ActiveSnapDirs() {
		if strings.HasPrefix(realPath(d)+string(filepath.Separator), root) {
			return true
		}
	}
	return false
}
