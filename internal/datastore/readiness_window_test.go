package datastore

import (
	"testing"
	"time"
)

func TestConfig_ReadinessWindow(t *testing.T) {
	const day = 24 * time.Hour
	cases := []struct {
		name          string
		recoveryCheck string
		want          time.Duration
	}{
		{name: "hourly", recoveryCheck: "hourly", want: 7 * day},
		{name: "daily", recoveryCheck: "daily", want: 7 * day},
		{name: "weekly", recoveryCheck: "weekly", want: 8 * day},
		{name: "monthly", recoveryCheck: "monthly", want: 31 * day},
		{name: "off", recoveryCheck: "off", want: 7 * day},
		{name: "empty defaults to weekly", recoveryCheck: "", want: 8 * day},
		{name: "unrecognized floors at 7 days", recoveryCheck: "yearly", want: 7 * day},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{RecoveryCheck: tc.recoveryCheck}
			if got := cfg.ReadinessWindow(); got != tc.want {
				t.Fatalf("Config{RecoveryCheck: %q}.ReadinessWindow() = %v, want %v", tc.recoveryCheck, got, tc.want)
			}
		})
	}
}
