package datastore

import (
	"testing"
	"time"
)

func TestParseOutdatedAfter(t *testing.T) {
	day := 24 * time.Hour
	good := map[string]time.Duration{"0d": 0, "1d": day, "30d": 30 * day, "3650d": 3650 * day}
	for in, want := range good {
		if got, err := ParseOutdatedAfter(in); err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "30", "+30d", "30days", "30 d", "00d", "007d", "3651d", "99999d", "-5d", "1.5d", "30D"} {
		if _, err := ParseOutdatedAfter(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestReverifyAgeSaysWhenASavedValueIsNotUnderstood(t *testing.T) {
	cases := []struct {
		saved      string
		age        time.Duration
		label      string
		understood bool
	}{
		{"", 30 * 24 * time.Hour, "30d", true},
		{"0d", 0, "0d", true},
		{"7d", 7 * 24 * time.Hour, "7d", true},
		{"banana", 30 * 24 * time.Hour, "30d", false},
	}
	for _, c := range cases {
		age, label, ok := VerifyJob{OutdatedAfter: c.saved}.ReverifyAge()
		if age != c.age || label != c.label || ok != c.understood {
			t.Errorf("%q: %v %q %v, want %v %q %v", c.saved, age, label, ok, c.age, c.label, c.understood)
		}
	}
}

// A job whose file holds an old bad age can still be saved, so the scheduler
// can record its next run (AC8). Only the API judges the age.
func TestJobStoreStillSavesAVerifyJobWithABadAge(t *testing.T) {
	s, err := NewJobStore[VerifyJob](t.TempDir() + "/verify.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(VerifyJob{Name: "old", Schedule: "daily", OutdatedAfter: "banana"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update("old", VerifyJob{Name: "old", Schedule: "daily", OutdatedAfter: "banana", NextRun: "2026-12-04T00:00:00Z"}); err != nil {
		t.Fatalf("the next run time could not be saved: %v", err)
	}
}
