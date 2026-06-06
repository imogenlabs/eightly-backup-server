package tasks

import (
	"errors"
	"testing"
	"time"
)

func TestRegistryLifecycle(t *testing.T) {
	r := NewRegistry()
	start := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	task := r.Start("backups", "gc", start)

	if got := r.List("backups"); len(got) != 1 || got[0].Status != StatusRunning {
		t.Fatalf("expected 1 running task, got %+v", got)
	}

	// 50% done after 10s -> ETA ~10s
	r.Progress(task, 50, 100, "sweeping", start.Add(10*time.Second))
	got := r.List("")
	if got[0].Current != 50 || got[0].Total != 100 || got[0].EtaSeconds != 10 {
		t.Errorf("bad progress/eta: %+v", got[0])
	}

	r.Finish(task, nil, start.Add(20*time.Second))
	got = r.List("backups")
	if got[0].Status != StatusDone || got[0].Current != 100 || got[0].FinishedAt == nil || got[0].EtaSeconds != 0 {
		t.Errorf("bad finish state: %+v", got[0])
	}
}

func TestRegistryFailureAndFilter(t *testing.T) {
	r := NewRegistry()
	now := time.Now()
	tk := r.Start("ds1", "verify", now)
	r.Finish(tk, errors.New("boom"), now)
	if got := r.List("ds1"); got[0].Status != StatusFailed || got[0].Error != "boom" {
		t.Errorf("expected failed/boom, got %+v", got[0])
	}
	// filter excludes other datastores
	r.Start("ds2", "gc", now)
	if got := r.List("ds1"); len(got) != 1 {
		t.Errorf("filter leaked: %+v", got)
	}
	if got := r.List(""); len(got) != 2 {
		t.Errorf("expected 2 unfiltered, got %d", len(got))
	}
}
