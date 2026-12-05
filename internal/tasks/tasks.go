// Package tasks is a small in-memory registry of long-running operations
// (GC, verify) with live progress, so the UI can show a progress bar + ETA
// while a synchronous request is in flight. One task per (datastore, type).
package tasks

import (
	"sync"
	"time"
)

type Status string

const (
	StatusRunning Status = "running"
	StatusDone    Status = "done"
	StatusFailed  Status = "failed"
)

// Task is a snapshot of an operation's progress. Fields are only mutated
// through the Registry under its lock; callers receive copies.
type Task struct {
	ID         string     `json:"id"` // datastore/type
	Type       string     `json:"type"`
	Datastore  string     `json:"datastore"`
	Status     Status     `json:"status"`
	Current    int        `json:"current"`
	Total      int        `json:"total"`
	Stage      string     `json:"stage"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	EtaSeconds int        `json:"eta_seconds"`
	Error      string     `json:"error,omitempty"`
}

type Registry struct {
	mu    sync.Mutex
	tasks map[string]*Task
}

func NewRegistry() *Registry { return &Registry{tasks: map[string]*Task{}} }

// Default is the process-wide registry used by the API handlers.
var Default = NewRegistry()

func key(datastore, typ string) string { return datastore + "/" + typ }

// Start registers (or replaces) a running task for the datastore+type.
func (r *Registry) Start(datastore, typ string, now time.Time) *Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := &Task{
		ID: key(datastore, typ), Type: typ, Datastore: datastore,
		Status: StatusRunning, StartedAt: now, Stage: "starting",
	}
	r.tasks[t.ID] = t
	return t
}

// Progress updates current/total/stage for a task and recomputes ETA.
func (r *Registry) Progress(t *Task, current, total int, stage string, now time.Time) {
	if t == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Current, t.Total, t.Stage = current, total, stage
	if current > 0 && total > current {
		elapsed := now.Sub(t.StartedAt).Seconds()
		t.EtaSeconds = int(elapsed / float64(current) * float64(total-current))
	} else {
		t.EtaSeconds = 0
	}
}

// Finish marks a task done or failed.
// Paused ends a task that did nothing on purpose: it is neither a failure nor
// work done.
func (r *Registry) Paused(t *Task, why string, now time.Time) {
	if t == nil {
		return
	}
	r.Finish(t, nil, now)
	r.mu.Lock()
	t.Stage = "paused: " + why
	r.mu.Unlock()
}

func (r *Registry) Finish(t *Task, err error, now time.Time) {
	if t == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.FinishedAt = &now
	t.EtaSeconds = 0
	if err != nil {
		t.Status, t.Error = StatusFailed, err.Error()
	} else {
		t.Status, t.Stage = StatusDone, "complete"
		if t.Total > 0 {
			t.Current = t.Total
		}
	}
}

// List returns copies of all tasks, optionally filtered by datastore.
func (r *Registry) List(datastore string) []Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Task, 0, len(r.tasks))
	for _, t := range r.tasks {
		if datastore != "" && t.Datastore != datastore {
			continue
		}
		out = append(out, *t)
	}
	return out
}
