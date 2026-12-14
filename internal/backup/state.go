package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// What the server remembers between restarts, kept beside the datastore so a
// status read never has to walk it: when garbage collection last finished, what
// the last cleanup did, and each group's retention as its box last sent it.
//
// Both files hold plain JSON and are replaced atomically. A datastore walker
// that looks for .fidx/.didx/index.json never sees them.

const (
	stateFile     = ".ebs-state.json"
	retentionFile = ".ebs-retention.json"
)

var stateMu sync.Mutex

// CleanupReport is what one scheduled prune-and-collect pass did.
type CleanupReport struct {
	StartedAt        time.Time `json:"started_at"`
	FinishedAt       time.Time `json:"finished_at"`
	GroupsPruned     int       `json:"groups_pruned"`
	SnapshotsRemoved int       `json:"snapshots_removed"`
	// UnfinishedRemoved counts what uploads and pulls that died half way left
	// behind and this pass removed, once a day old (EBS-219).
	UnfinishedRemoved int       `json:"unfinished_removed,omitempty"`
	Errors            []string  `json:"errors,omitempty"`
	GC                *GCResult `json:"gc,omitempty"`
	// IndexRowsAdded is how many on-disk chunks the chunk index had no row for.
	IndexRowsAdded int `json:"index_rows_added,omitempty"`
	// Job names the scheduled prune-and-GC job that ran this pass; empty for
	// the built-in pass that applies each group's remembered retention.
	Job string `json:"job,omitempty"`
	// Paused holds the reasons when the pass deleted nothing because backups
	// have vanished (EBS-220).
	Paused []string `json:"paused,omitempty"`
}

// State is the persisted record of cleanup work.
type State struct {
	LastGCTime  *time.Time     `json:"last_gc_time,omitempty"`
	LastGC      *GCResult      `json:"last_gc,omitempty"`
	LastCleanup *CleanupReport `json:"last_cleanup,omitempty"`
	// LastBuiltinCleanup is when the built-in pass last finished. Scheduled
	// jobs also fill LastCleanup, so the built-in pass is timed by this alone:
	// an hourly job must not keep remembered retentions from ever running.
	LastBuiltinCleanup *time.Time `json:"last_builtin_cleanup,omitempty"`
	// GCPaused is set while cleanup refuses to delete because backups have
	// gone that the server did not remove (EBS-220).
	GCPaused *GCPause `json:"gc_paused,omitempty"`
	// RecoveryKeyConfirmedAt is when the owner last confirmed their saved
	// recovery key matches this datastore's key without sending the key to the
	// server (EBS-240).
	RecoveryKeyConfirmedAt *time.Time `json:"recovery_key_confirmed_at,omitempty"`
	// LastRecoveryCheck is when the built-in recovery check pass last finished.
	LastRecoveryCheck *time.Time `json:"last_recovery_check,omitempty"`
	// RecoveryAlerts remembers which backup+outcome alerts have already been
	// sent (keyed "type/id/time|outcome") so a repeat check or server restart
	// never alerts twice for the same backup and outcome (EBS-240).
	RecoveryAlerts map[string]bool `json:"recovery_alerts,omitempty"`
}

// LoadState reads the state; a datastore that has never been cleaned returns an
// empty State, not an error.
func LoadState(datastorePath string) (*State, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	return loadStateLocked(datastorePath)
}

func loadStateLocked(datastorePath string) (*State, error) {
	var st State
	if err := readJSON(filepath.Join(datastorePath, stateFile), &st); err != nil {
		return &State{}, err
	}
	return &st, nil
}

func updateState(datastorePath string, fn func(*State)) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := loadStateLocked(datastorePath)
	if err != nil {
		var syn *json.SyntaxError
		var typ *json.UnmarshalTypeError
		if !errors.As(err, &syn) && !errors.As(err, &typ) && !errors.Is(err, io.ErrUnexpectedEOF) {
			// A disk or permission error: leave the file alone and say so.
			return fmt.Errorf("read %s: %w", stateFile, err)
		}
		// A damaged record is replaced rather than blocking the new fact, but
		// a copy of it is kept first so nothing in it is lost.
		path := filepath.Join(datastorePath, stateFile)
		keep := path + ".damaged-" + time.Now().UTC().Format("20060102T150405.000000000Z")
		if rerr := os.Rename(path, keep); rerr != nil {
			return fmt.Errorf("keep damaged %s: %w", stateFile, rerr)
		}
		log.Printf("[state] %s is damaged (%v); kept it as %s", stateFile, err, filepath.Base(keep))
		st = &State{}
	}
	fn(st)
	return writeJSON(filepath.Join(datastorePath, stateFile), st)
}

func recordGC(datastorePath string, res *GCResult, at time.Time) error {
	return updateState(datastorePath, func(st *State) {
		st.LastGCTime = &at
		st.LastGC = res
		st.GCPaused = nil
	})
}

// RecordRecoveryKeyConfirmed stores when the owner last proved possession of
// this datastore's recovery key. Like check bookkeeping, it does not bump the
// datastore change counter.
func RecordRecoveryKeyConfirmed(datastorePath string, at time.Time) error {
	utc := at.UTC()
	return updateState(datastorePath, func(st *State) {
		st.RecoveryKeyConfirmedAt = &utc
	})
}

// RecordRecoveryCheckRun persists when the built-in recovery check pass last
// finished, without calling MarkChanged so idle cleanup skips stay intact.
func RecordRecoveryCheckRun(datastorePath string, at time.Time) error {
	t := at.UTC()
	return updateState(datastorePath, func(st *State) {
		st.LastRecoveryCheck = &t
	})
}

// RecoveryAlertSent reports whether an alert for backup+outcome was already
// persisted in the datastore's state file.
func RecoveryAlertSent(datastorePath, alertKey string) bool {
	st, err := LoadState(datastorePath)
	if err != nil || st == nil {
		return false
	}
	return st.RecoveryAlerts[alertKey]
}

// RecordRecoveryAlert marks backup+outcome as alerted in the datastore's state
// file and drops entries for backups that no longer exist on disk.
func RecordRecoveryAlert(datastorePath, alertKey string) error {
	return updateState(datastorePath, func(st *State) {
		if st.RecoveryAlerts == nil {
			st.RecoveryAlerts = map[string]bool{}
		}
		for k := range st.RecoveryAlerts {
			snap, _, ok := strings.Cut(k, "|")
			if !ok || !validRecordKey(snap) {
				delete(st.RecoveryAlerts, k)
				continue
			}
			if _, err := os.Stat(filepath.Join(datastorePath, filepath.FromSlash(snap))); errors.Is(err, os.ErrNotExist) {
				delete(st.RecoveryAlerts, k)
			}
		}
		st.RecoveryAlerts[alertKey] = true
	})
}

// LoadRetentions returns each group's remembered policy, keyed "type/id".
func LoadRetentions(datastorePath string) (map[string]RetentionPolicy, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	return loadRetentionsLocked(datastorePath)
}

func loadRetentionsLocked(datastorePath string) (map[string]RetentionPolicy, error) {
	m := map[string]RetentionPolicy{}
	if err := readJSON(filepath.Join(datastorePath, retentionFile), &m); err != nil {
		return map[string]RetentionPolicy{}, err
	}
	return m, nil
}

// RememberRetention records the policy a box sent for one group, so the server
// can apply it on its own schedule. An all-zero policy forgets the group: it
// means "keep everything", and nothing may be deleted on its behalf.
func RememberRetention(datastorePath, backupType, backupID string, p RetentionPolicy) error {
	// A changed retention changes what the next cleanup removes.
	MarkChanged(datastorePath)
	stateMu.Lock()
	defer stateMu.Unlock()
	m, err := loadRetentionsLocked(datastorePath)
	if err != nil {
		return fmt.Errorf("read remembered retentions: %w", err)
	}
	key := backupType + "/" + backupID
	if allZero(p) {
		delete(m, key)
	} else {
		m[key] = p
	}
	return writeJSON(filepath.Join(datastorePath, retentionFile), m)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
