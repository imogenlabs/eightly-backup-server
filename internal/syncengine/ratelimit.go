package syncengine

import (
	"io"
	"strconv"
	"strings"
	"time"
)

// ParseRate converts a human bandwidth string ("10M", "512K", "1G", "2MB",
// "0"/"") into bytes per second. Suffixes are powers of 1024. 0 means no limit.
func ParseRate(s string) int64 {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return 0
	}
	s = strings.TrimSuffix(s, "B") // accept "MB"/"KB"/"GB" as well as "M"/"K"/"G"
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "K"):
		mult, s = 1024, strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "M"):
		mult, s = 1024*1024, strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "G"):
		mult, s = 1024*1024*1024, strings.TrimSuffix(s, "G")
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || n <= 0 {
		return 0
	}
	return int64(n * float64(mult))
}

// throttledReader caps throughput to bytesPerSec across all reads that share
// it, by sleeping when the observed rate runs ahead of the cap. A single
// limiter is shared by one sync run so the cap is per-job, not per-stream.
type throttledReader struct {
	r           io.Reader
	bytesPerSec int64
	start       time.Time
	read        *int64 // shared running total for the run
	now         func() time.Time
	sleep       func(time.Duration)
}

func (t *throttledReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 && t.bytesPerSec > 0 {
		*t.read += int64(n)
		// Time this many bytes *should* have taken at the cap; sleep off the
		// difference if we're ahead.
		want := time.Duration(float64(*t.read) / float64(t.bytesPerSec) * float64(time.Second))
		elapsed := t.now().Sub(t.start)
		if want > elapsed {
			t.sleep(want - elapsed)
		}
	}
	return n, err
}
