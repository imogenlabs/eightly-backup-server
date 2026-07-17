package datastore

import (
	"path/filepath"
	"testing"
)

func tempPruneStore(t *testing.T) *JobStore[PruneGCJob] {
	t.Helper()
	s := &JobStore[PruneGCJob]{filePath: filepath.Join(t.TempDir(), "prune-gc.json")}
	if err := s.load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	return s
}

// EBS-150. The scheduler is not a cron parser: it maps four cadence names to
// fixed intervals and treats everything else as daily. The job store validated
// only the name, so a job configured with "0 2 * * *" was accepted and then ran
// daily at whatever time it was first launched — never at 02:00, with nothing
// reported.
//
// SABOTAGE: drop the validateSchedule call in JobStore.Create -> RED.
func TestJobStore_RejectsCronAndUnknownSchedules(t *testing.T) {
	s := tempPruneStore(t)

	for _, bad := range []string{"0 2 * * *", "@daily", "every 5m", "yearly", "", "Daily"} {
		if _, err := s.Create(PruneGCJob{Name: "j", Schedule: bad}); err == nil {
			t.Fatalf("Create accepted unschedulable cadence %q", bad)
		}
	}
	if len(s.List()) != 0 {
		t.Fatalf("rejected jobs were still persisted: %d", len(s.List()))
	}
}

// Positive control: every cadence the scheduler understands must be accepted,
// so the guard cannot pass by rejecting everything.
func TestJobStore_AcceptsEverySupportedSchedule(t *testing.T) {
	for _, good := range Schedules {
		s := tempPruneStore(t)
		if _, err := s.Create(PruneGCJob{Name: "j", Schedule: good}); err != nil {
			t.Fatalf("Create rejected supported schedule %q: %v", good, err)
		}
	}
}

// Update must validate too, or a job can be edited into an unschedulable state.
func TestJobStore_UpdateRejectsBadSchedule(t *testing.T) {
	s := tempPruneStore(t)
	if _, err := s.Create(PruneGCJob{Name: "j", Schedule: "daily"}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := s.Update("j", PruneGCJob{Name: "j", Schedule: "0 2 * * *"}); err == nil {
		t.Fatal("Update accepted a cron string")
	}
	if got := s.List()[0].Schedule; got != "daily" {
		t.Fatalf("rejected update mutated the stored job: schedule=%q", got)
	}
}

func TestValidSchedule(t *testing.T) {
	for _, ok := range Schedules {
		if !ValidSchedule(ok) {
			t.Fatalf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "cron", "0 2 * * *", "DAILY"} {
		if ValidSchedule(bad) {
			t.Fatalf("%q should be invalid", bad)
		}
	}
}
