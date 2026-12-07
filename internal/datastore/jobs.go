package datastore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

var jobNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

// Schedules are the only cadences the scheduler understands. It is NOT a cron
// parser: internal/scheduler maps these four names to fixed intervals and
// treats everything else as daily. Accepting an arbitrary string here meant a
// job configured with a cron expression like "0 2 * * *" silently ran daily at
// whatever time it happened to be first launched (EBS-150).
var Schedules = []string{"hourly", "daily", "weekly", "monthly"}

// ValidSchedule reports whether the scheduler can actually honour s.
func ValidSchedule(s string) bool {
	for _, v := range Schedules {
		if s == v {
			return true
		}
	}
	return false
}

// scheduled is implemented by job types that carry a cadence, so JobStore can
// validate it on write the same way it validates the name.
type scheduled interface {
	getSchedule() string
}

// validateSchedule rejects a cadence the scheduler cannot honour. Jobs already
// on disk with an unrecognised schedule keep working (the scheduler still falls
// back to daily, now with a warning) — this only stops new bad values entering.
func validateSchedule(item any) error {
	sc, ok := item.(scheduled)
	if !ok {
		return nil
	}
	if !ValidSchedule(sc.getSchedule()) {
		return fmt.Errorf("invalid schedule %q: must be one of %s (cron expressions are not supported)",
			sc.getSchedule(), strings.Join(Schedules, ", "))
	}
	return nil
}

type PruneGCJob struct {
	Name        string `json:"name"`
	Schedule    string `json:"schedule"`
	KeepLast    int    `json:"keep_last"`
	KeepHourly  int    `json:"keep_hourly"`
	KeepDaily   int    `json:"keep_daily"`
	KeepWeekly  int    `json:"keep_weekly"`
	KeepMonthly int    `json:"keep_monthly"`
	KeepYearly  int    `json:"keep_yearly"`
	Comment     string `json:"comment"`
	NextRun     string `json:"next_run"`
}

func (j PruneGCJob) getName() string     { return j.Name }
func (j PruneGCJob) getSchedule() string { return j.Schedule }

type SyncJob struct {
	Name            string `json:"name"`
	Remote          string `json:"remote"`
	RemoteDatastore string `json:"remote_datastore"`
	Direction       string `json:"direction"`        // "pull" (default), "push", or "cloud"
	Target          string `json:"target,omitempty"` // S3 target name; used when Direction=="cloud"
	Schedule        string `json:"schedule"`
	BandwidthLimit  string `json:"bandwidth_limit"` // e.g. "10M"; empty = unlimited
	Owner           string `json:"owner"`
	Comment         string `json:"comment"`
	NextRun         string `json:"next_run"`
}

func (j SyncJob) getName() string     { return j.Name }
func (j SyncJob) getSchedule() string { return j.Schedule }

// VerifyJob is a scheduled verify. OutdatedAfter is its re-verify age: a backup
// that passed is not read again until it is that old. An old jobs file may still
// carry ignore_verified; it is ignored, and a re-verify age of 0d is how an
// owner now turns skipping off.
type VerifyJob struct {
	Name          string `json:"name"`
	Schedule      string `json:"schedule"`
	OutdatedAfter string `json:"outdated_after"`
	Comment       string `json:"comment"`
	NextRun       string `json:"next_run"`
}

func (j VerifyJob) getName() string     { return j.Name }
func (j VerifyJob) getSchedule() string { return j.Schedule }

// DefaultOutdatedAfter is the re-verify age of a job that does not set one.
const DefaultOutdatedAfter = "30d"

const maxOutdatedAfterDays = 3650

var outdatedAfterRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})d$`)

// ParseOutdatedAfter reads a re-verify age: a whole number of days, 0 to 3650,
// followed by "d". Nothing else is accepted, so "30days" or "+30d" is an error
// instead of a guess.
func ParseOutdatedAfter(s string) (time.Duration, error) {
	if m := outdatedAfterRe.FindStringSubmatch(s); m != nil {
		if days, _ := strconv.Atoi(m[1]); days <= maxOutdatedAfterDays {
			return time.Duration(days) * 24 * time.Hour, nil
		}
	}
	return 0, fmt.Errorf("invalid re-verify age %q: use a whole number of days followed by d, from 0d to %dd, for example 30d (0d reads everything every run)",
		s, maxOutdatedAfterDays)
}

// ReverifyAge is the re-verify age the job runs with. An empty value means 30
// days. A saved value that cannot be read (the API refuses these now, but an
// old file may hold one) also runs as 30 days; understood is false then, so the
// scheduler and the job list can say so instead of hiding the correction.
func (j VerifyJob) ReverifyAge() (age time.Duration, label string, understood bool) {
	if j.OutdatedAfter == "" {
		d, _ := ParseOutdatedAfter(DefaultOutdatedAfter)
		return d, DefaultOutdatedAfter, true
	}
	d, err := ParseOutdatedAfter(j.OutdatedAfter)
	if err != nil {
		d, _ = ParseOutdatedAfter(DefaultOutdatedAfter)
		return d, DefaultOutdatedAfter, false
	}
	return d, j.OutdatedAfter, true
}

type named interface {
	getName() string
}

type JobStore[T named] struct {
	mu       sync.RWMutex
	items    []T
	filePath string
	retired  bool // its datastore was deleted; nothing more is written
}

func NewJobStore[T named](filePath string) (*JobStore[T], error) {
	s := &JobStore[T]{filePath: filePath}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *JobStore[T]) load() error {
	data, err := platform.ReadJSONWithRecovery(s.filePath)
	if errors.Is(err, platform.ErrNoStore) {
		s.items = []T{}
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		s.items = []T{}
		return nil
	}
	var items []T
	if err := json.Unmarshal(data, &items); err != nil {
		return err
	}
	s.items = items
	return nil
}

func (s *JobStore[T]) save() error {
	if s.retired {
		return fmt.Errorf("the datastore these jobs belonged to was deleted")
	}
	return platform.AtomicWriteJSON(s.filePath, s.items)
}

func (s *JobStore[T]) retire() {
	s.mu.Lock()
	s.retired = true
	s.mu.Unlock()
}

// Mutate changes one job in place. With persist false the change is kept in
// memory only and reaches the file with the next change that is saved: the
// scheduler uses that for the next run time of a run that did nothing, so an
// idle server does not write to the disk the job files are on.
func (s *JobStore[T]) Mutate(name string, change func(*T), persist bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.items {
		if s.items[i].getName() != name {
			continue
		}
		prev := s.items[i]
		change(&s.items[i])
		if s.items[i].getName() != name {
			s.items[i] = prev
			return fmt.Errorf("job name cannot be changed")
		}
		if !persist {
			return nil
		}
		if err := s.save(); err != nil {
			s.items[i] = prev
			return err
		}
		return nil
	}
	return fmt.Errorf("job '%s' not found", name)
}

func (s *JobStore[T]) List() []T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]T, len(s.items))
	copy(out, s.items)
	return out
}

func (s *JobStore[T]) Create(item T) (*T, error) {
	name := item.getName()
	if !jobNameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid job name: must be alphanumeric with dashes/underscores")
	}
	if err := validateSchedule(item); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.items {
		if existing.getName() == name {
			return nil, fmt.Errorf("job '%s' already exists", name)
		}
	}

	s.items = append(s.items, item)
	if err := s.save(); err != nil {
		s.items = s.items[:len(s.items)-1]
		return nil, err
	}
	created := s.items[len(s.items)-1]
	return &created, nil
}

// Update replaces an existing job (matched by name) in place.
func (s *JobStore[T]) Update(name string, item T) (*T, error) {
	if item.getName() != name {
		return nil, fmt.Errorf("job name cannot be changed")
	}
	if err := validateSchedule(item); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.items {
		if s.items[i].getName() == name {
			prev := s.items[i]
			s.items[i] = item
			if err := s.save(); err != nil {
				s.items[i] = prev
				return nil, err
			}
			updated := s.items[i]
			return &updated, nil
		}
	}
	return nil, fmt.Errorf("job '%s' not found", name)
}

func (s *JobStore[T]) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.items {
		if s.items[i].getName() == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("job '%s' not found", name)
	}
	prev := append([]T(nil), s.items...)
	s.items = append(s.items[:idx], s.items[idx+1:]...)
	if err := s.save(); err != nil {
		// The list is shared: a job that could not be removed on disk must
		// stay in it, or it would vanish and stop running until a restart.
		s.items = prev
		return err
	}
	return nil
}

const defaultJobBasePath = "/var/lib/eightly-backup/"

// jobBasePath is a var, not a const, so tests can redirect job storage away
// from /var/lib via SetJobBasePath. Production never changes it.
var jobBasePath = defaultJobBasePath

// SetJobBasePath overrides where per-datastore job files live and returns a
// restore function. Test-only; the production path is the default const.
func SetJobBasePath(dir string) (restore func()) {
	prev := jobBasePath
	jobBasePath = dir
	return func() { jobBasePath = prev }
}

func PruneGCStorePath(datastoreName string) string {
	return jobBasePath + datastoreName + "-prune-gc.json"
}

func SyncJobStorePath(datastoreName string) string {
	return jobBasePath + datastoreName + "-sync-jobs.json"
}

func VerifyJobStorePath(datastoreName string) string {
	return jobBasePath + datastoreName + "-verify-jobs.json"
}

// DeleteJobStores removes every job file belonging to a datastore. Called when
// the datastore is deleted, so a later datastore that reuses the name does not
// silently inherit the dead one's jobs — including sync jobs pointing at
// someone else's remote (EBS-149).
//
// A missing file is not an error (the datastore may have had no jobs of that
// kind). Any other removal failure is collected and returned so the caller can
// surface that cleanup was incomplete.
func DeleteJobStores(datastoreName string) error {
	jobManagersMu.Lock()
	if jm, ok := jobManagers[jobBasePath+datastoreName]; ok {
		jm.PruneGC.retire()
		jm.SyncJobs.retire()
		jm.VerifyJobs.retire()
		delete(jobManagers, jobBasePath+datastoreName)
	}
	// Held until the files are gone, so nothing can load them again between
	// the list being dropped and the files being removed.
	defer jobManagersMu.Unlock()

	var errs []error
	for _, path := range []string{
		PruneGCStorePath(datastoreName),
		SyncJobStorePath(datastoreName),
		VerifyJobStorePath(datastoreName),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// JobManager holds job stores for a specific datastore.
type JobManager struct {
	PruneGC    *JobStore[PruneGCJob]
	SyncJobs   *JobStore[SyncJob]
	VerifyJobs *JobStore[VerifyJob]
}

// One JobManager per datastore, loaded from its files once and then shared by
// the dashboard and the scheduler. The files are read again only after a
// restart, so the scheduler's every-minute look at the jobs opens nothing; a
// job file edited by hand needs a restart to be seen.
var (
	jobManagersMu sync.Mutex
	jobManagers   = map[string]*JobManager{}
)

// NewJobManager returns the datastore's job lists, loading them on first use.
func NewJobManager(datastoreName string) (*JobManager, error) {
	jobManagersMu.Lock()
	defer jobManagersMu.Unlock()
	key := jobBasePath + datastoreName
	if jm, ok := jobManagers[key]; ok {
		return jm, nil
	}
	jm, err := loadJobManager(datastoreName)
	if err != nil {
		return nil, err
	}
	jobManagers[key] = jm
	return jm, nil
}

func loadJobManager(datastoreName string) (*JobManager, error) {
	pg, err := NewJobStore[PruneGCJob](PruneGCStorePath(datastoreName))
	if err != nil {
		return nil, fmt.Errorf("load prune-gc jobs: %w", err)
	}
	sj, err := NewJobStore[SyncJob](SyncJobStorePath(datastoreName))
	if err != nil {
		return nil, fmt.Errorf("load sync jobs: %w", err)
	}
	vj, err := NewJobStore[VerifyJob](VerifyJobStorePath(datastoreName))
	if err != nil {
		return nil, fmt.Errorf("load verify jobs: %w", err)
	}
	return &JobManager{
		PruneGC:    pg,
		SyncJobs:   sj,
		VerifyJobs: vj,
	}, nil
}
