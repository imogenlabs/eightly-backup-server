package backup

import (
	"testing"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// A check that rebuilt nothing has not shown that anything comes back, and a
// check of part of a backup is a sample whatever its report says.
func TestRecordCheck_StoresWhatTheCheckReallyShowed(t *testing.T) {
	storeRoot := t.TempDir()
	hash := makeCheckSnapshot(t, storeRoot, "host", "laptop", "2026-04-01T12:00:00Z", chunkfmt.PathFormatEscaped)

	empty := validCheckRecord(hash)
	empty.FilesChecked, empty.FilesTotal = 0, 0
	if err := RecordCheck(storeRoot, empty); err != nil {
		t.Fatalf("RecordCheck: %v", err)
	}
	part := validCheckRecord(hash)
	part.FilesChecked, part.FilesTotal, part.Sample = 4, 10, false
	if err := RecordCheck(storeRoot, part); err != nil {
		t.Fatalf("RecordCheck: %v", err)
	}

	recs, err := ListChecks(storeRoot, "host", "laptop")
	if err != nil || len(recs) != 2 {
		t.Fatalf("ListChecks = %v, %v; want 2 records", recs, err)
	}
	var sawEmpty, sawPart bool
	for _, r := range recs {
		switch r.FilesTotal {
		case 0:
			sawEmpty = true
			if r.Outcome != CheckOutcomeCouldNotCheck {
				t.Fatalf("a check of nothing was stored as %q, want could_not_check", r.Outcome)
			}
		case 10:
			sawPart = true
			if !r.Sample {
				t.Fatal("a check of 4 of 10 files was not stored as a sample")
			}
		}
	}
	if !sawEmpty || !sawPart {
		t.Fatalf("records = %+v", recs)
	}
}
