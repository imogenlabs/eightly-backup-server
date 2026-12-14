package datastore

import (
	"path/filepath"
	"testing"
)

func TestRecoveryCheckOptionDefaultsAndValidation(t *testing.T) {
	var cfg Config
	if got := cfg.EffectiveRecoveryCheck(); got != "weekly" {
		t.Fatalf("default EffectiveRecoveryCheck = %q, want weekly", got)
	}
	if DefaultRecoveryCheck != "weekly" {
		t.Fatalf("DefaultRecoveryCheck = %q, want weekly", DefaultRecoveryCheck)
	}
	for _, good := range append([]string{RecoveryCheckOff}, Schedules...) {
		if !ValidRecoveryCheck(good) {
			t.Errorf("ValidRecoveryCheck(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "0 2 * * *", "yearly", "never", "on"} {
		if ValidRecoveryCheck(bad) {
			t.Errorf("ValidRecoveryCheck(%q) = true, want false", bad)
		}
	}

	mgr := NewTestManagerWithPath(filepath.Join(t.TempDir(), "datastores.json"), TestConfig("main", t.TempDir()))
	off := RecoveryCheckOff
	updated, err := mgr.UpdateOptions("main", nil, nil, nil, &off)
	if err != nil {
		t.Fatalf("UpdateOptions(off): %v", err)
	}
	if updated.EffectiveRecoveryCheck() != "off" {
		t.Fatalf("got %q, want off", updated.EffectiveRecoveryCheck())
	}

	bad := "0 3 * * 0"
	if _, err := mgr.UpdateOptions("main", nil, nil, nil, &bad); err == nil {
		t.Fatal("expected error for cron expression in recovery_check")
	}
	if got := mgr.Get("main").EffectiveRecoveryCheck(); got != "off" {
		t.Fatalf("invalid update mutated recovery_check to %q", got)
	}
}
