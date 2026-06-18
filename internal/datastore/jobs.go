package datastore

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"

	"github.com/imogenlabs/eightly-backup-server/internal/platform"
)

var jobNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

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

func (j PruneGCJob) getName() string { return j.Name }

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

func (j SyncJob) getName() string { return j.Name }

type VerifyJob struct {
	Name           string `json:"name"`
	Schedule       string `json:"schedule"`
	IgnoreVerified bool   `json:"ignore_verified"`
	OutdatedAfter  string `json:"outdated_after"`
	Comment        string `json:"comment"`
	NextRun        string `json:"next_run"`
}

func (j VerifyJob) getName() string { return j.Name }

type named interface {
	getName() string
}

type JobStore[T named] struct {
	mu       sync.RWMutex
	items    []T
	filePath string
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
	return platform.AtomicWriteJSON(s.filePath, s.items)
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
	s.items = append(s.items[:idx], s.items[idx+1:]...)
	return s.save()
}

const jobBasePath = "/var/lib/eightly-backup/"

func PruneGCStorePath(datastoreName string) string {
	return jobBasePath + datastoreName + "-prune-gc.json"
}

func SyncJobStorePath(datastoreName string) string {
	return jobBasePath + datastoreName + "-sync-jobs.json"
}

func VerifyJobStorePath(datastoreName string) string {
	return jobBasePath + datastoreName + "-verify-jobs.json"
}

// JobManager holds job stores for a specific datastore.
type JobManager struct {
	PruneGC    *JobStore[PruneGCJob]
	SyncJobs   *JobStore[SyncJob]
	VerifyJobs *JobStore[VerifyJob]
}

func NewJobManager(datastoreName string) (*JobManager, error) {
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
