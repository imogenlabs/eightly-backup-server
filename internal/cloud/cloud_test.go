package cloud

import (
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
)

func TestKeyJoinsPrefix(t *testing.T) {
	cases := []struct {
		prefix string
		parts  []string
		want   string
	}{
		{"backups", []string{"chunks", "abc"}, "backups/chunks/abc"},
		{"", []string{"chunks", "abc"}, "chunks/abc"},
		{"/p/", []string{"vm", "100", "ts", "index.json"}, "p/vm/100/ts/index.json"},
		{"", []string{"", "x"}, "x"},
	}
	for _, c := range cases {
		got := Target{Prefix: c.prefix}.key(c.parts...)
		if got != c.want {
			t.Errorf("key(prefix=%q, %v)=%q want %q", c.prefix, c.parts, got, c.want)
		}
	}
}

func TestPutOptsObjectLock(t *testing.T) {
	// No lock when ObjectLockDays==0.
	o := Target{}.putOpts("application/octet-stream", time.Now())
	if o.Mode != "" || !o.RetainUntilDate.IsZero() {
		t.Errorf("no object lock expected when days=0, got mode=%q until=%v", o.Mode, o.RetainUntilDate)
	}
	// Compliance retention when configured.
	o = Target{ObjectLockDays: 7}.putOpts("application/octet-stream", time.Now())
	if o.Mode != minio.Compliance {
		t.Errorf("expected Compliance retention mode, got %q", o.Mode)
	}
	if o.RetainUntilDate.IsZero() {
		t.Error("expected a retain-until date when ObjectLockDays>0")
	}
}
