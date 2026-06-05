package syncengine

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestParseRate(t *testing.T) {
	cases := map[string]int64{
		"":      0,
		"0":     0,
		"10M":   10 * 1024 * 1024,
		"10MB":  10 * 1024 * 1024,
		"512K":  512 * 1024,
		"1G":    1024 * 1024 * 1024,
		"2":     2,
		"bogus": 0,
	}
	for in, want := range cases {
		if got := ParseRate(in); got != want {
			t.Errorf("ParseRate(%q)=%d want %d", in, got, want)
		}
	}
}

func TestThrottledReaderSleepsWhenAhead(t *testing.T) {
	var slept time.Duration
	read := new(int64)
	start := time.Unix(0, 0)
	clock := start
	tr := &throttledReader{
		r:           bytes.NewReader(make([]byte, 1000)),
		bytesPerSec: 100, // 1000 bytes should pace out to ~10s
		start:       start,
		read:        read,
		now:         func() time.Time { return clock },
		sleep:       func(d time.Duration) { slept += d },
	}
	if _, err := io.ReadAll(tr); err != nil {
		t.Fatal(err)
	}
	// 1000 bytes at 100 B/s = 10s of pacing while no real time elapsed.
	if slept < 9*time.Second {
		t.Errorf("expected ~10s of throttle sleep, got %s", slept)
	}
}
