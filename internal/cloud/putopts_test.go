package cloud

import (
	"testing"
	"time"
)

// S3 answers "Content-MD5 OR x-amz-checksum- HTTP header is required for Put
// Object requests with Object Lock parameters" when a locked write has neither,
// so every Object Lock upload failed (found on a real S3 gateway, 29 Nov 2026).
func TestLockedWritesCarryAChecksum(t *testing.T) {
	locked := Target{ObjectLockDays: 30}.putOpts("application/octet-stream", time.Now())
	if !locked.SendContentMd5 {
		t.Fatal("a write with Object Lock parameters must send Content-MD5")
	}
	if locked.Mode == "" || locked.RetainUntilDate.IsZero() {
		t.Fatal("a locked write must carry its retention")
	}
	if plain := (Target{}).putOpts("application/octet-stream", time.Now()); plain.Mode != "" {
		t.Fatal("an unlocked target must not set Object Lock parameters")
	}
}
