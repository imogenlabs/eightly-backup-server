package session

import (
	"errors"
	"testing"
	"time"
)

// Cancelling a session that has already gone (cancelled, finished, expired or
// never there) says so with ErrSessionGone, so the API answers 404 and a
// client that retries a cancel whose reply it lost can tell it is done.
func TestCancelOfAGoneSessionIsErrSessionGone(t *testing.T) {
	sm, _ := testSessionManager(t)
	if err := sm.Cancel("no-such-session"); !errors.Is(err, ErrSessionGone) {
		t.Fatalf("Cancel of an unknown session: want ErrSessionGone, got %v", err)
	}
	s, err := sm.Create("teststore", "vm", "100", time.Date(2026, 12, 12, 5, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.Cancel(s.ID); err != nil {
		t.Fatal(err)
	}
	if err := sm.Cancel(s.ID); !errors.Is(err, ErrSessionGone) {
		t.Fatalf("second Cancel: want ErrSessionGone, got %v", err)
	}
}
