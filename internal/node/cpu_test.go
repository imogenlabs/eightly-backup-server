package node

import "testing"

// EBS-151. /proc/stat holds cumulative jiffies since boot. The old code divided
// one sample by its own total, producing a lifetime average that barely moves
// on a long-lived box — it was never current load.
//
// SABOTAGE: make observe() ignore prev and always return the since-boot
// average -> the "busy interval" cases below go RED.
func TestCPUTracker_ReportsIntervalRateNotLifetimeAverage(t *testing.T) {
	tr := &cpuTracker{}

	// Boot history: a week of near-idle. Lifetime average is ~1% busy.
	tr.observe(cpuSample{busy: 1000, idle: 99000, iowait: 0})

	// Next interval: 100 jiffies, entirely busy. Current load is 100%,
	// even though the lifetime average is still ~1%.
	usage, _ := tr.observe(cpuSample{busy: 1100, idle: 99000, iowait: 0})

	if usage < 99.9 {
		t.Fatalf("CPU usage over a fully-busy interval = %.2f%%, want ~100%% (lifetime average would be ~1%%)", usage)
	}
}

func TestCPUTracker_IODelayIsIntervalRate(t *testing.T) {
	tr := &cpuTracker{}
	tr.observe(cpuSample{busy: 100, idle: 100, iowait: 0})

	// Interval of 200 jiffies, half of it iowait.
	_, io := tr.observe(cpuSample{busy: 200, idle: 100, iowait: 100})
	if io < 49.9 || io > 50.1 {
		t.Fatalf("io delay = %.2f%%, want ~50%%", io)
	}
}

// The first call has no previous sample. It must fall back to the since-boot
// average rather than reporting a misleading 0%.
func TestCPUTracker_FirstSampleFallsBackToSinceBoot(t *testing.T) {
	tr := &cpuTracker{}
	usage, _ := tr.observe(cpuSample{busy: 50, idle: 50, iowait: 0})
	if usage < 49.9 || usage > 50.1 {
		t.Fatalf("first-sample usage = %.2f%%, want ~50%% (since-boot fallback)", usage)
	}
}

// An idle interval must read ~0% even when the box has a busy history — the
// mirror of the first test, so the fix can't pass by always returning ~100%.
func TestCPUTracker_IdleIntervalReadsZero(t *testing.T) {
	tr := &cpuTracker{}
	tr.observe(cpuSample{busy: 90000, idle: 10000, iowait: 0})

	usage, _ := tr.observe(cpuSample{busy: 90000, idle: 10100, iowait: 0})
	if usage > 0.1 {
		t.Fatalf("idle interval usage = %.2f%%, want ~0%% (lifetime average would be ~90%%)", usage)
	}
}

// Counters can go backwards (suspend/resume, container restart). A negative
// delta is meaningless, so fall back rather than emit a nonsense number.
func TestCPUTracker_HandlesCounterReset(t *testing.T) {
	tr := &cpuTracker{}
	tr.observe(cpuSample{busy: 90000, idle: 10000, iowait: 0})

	usage, _ := tr.observe(cpuSample{busy: 10, idle: 90, iowait: 0}) // reset
	if usage < 0 || usage > 100 {
		t.Fatalf("usage after counter reset = %.2f%%, want a sane 0-100 value", usage)
	}
}

func TestParseCPUSample(t *testing.T) {
	s, ok := parseCPUSample("cpu  100 20 30 400 50 0 0 0 0 0")
	if !ok {
		t.Fatal("failed to parse a valid cpu line")
	}
	if s.busy != 150 { // user+nice+system
		t.Fatalf("busy = %v, want 150", s.busy)
	}
	if s.idle != 400 || s.iowait != 50 {
		t.Fatalf("idle=%v iowait=%v, want 400/50", s.idle, s.iowait)
	}
	if _, ok := parseCPUSample("cpu 1 2 3"); ok {
		t.Fatal("short cpu line must not parse")
	}
}
